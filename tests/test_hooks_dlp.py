# SPDX-License-Identifier: Apache-2.0
"""Dispatch-guard integration and adversarial tests for the 3-axis DLP engine (#1291)."""

from __future__ import annotations

import copy
import json
import os
import re
from pathlib import Path
from typing import Any

import pytest

from agentsdata import agents_dict
from safo import hooks, paceroute
from safo.agentsfile import parse_agents


def _doc_with(
    *,
    dlp: dict[str, Any] | None = None,
    repos: dict[str, Any] | None = None,
    tracking_repos: list[str] | None = None,
) -> Any:
    data = copy.deepcopy(agents_dict())
    if dlp is not None:
        data["dlp"] = dlp
    if repos is not None:
        data["repos"] = repos
    if tracking_repos is not None:
        data["hooks"] = {**data.get("hooks", {}), "tracking_repos": tracking_repos}
    return parse_agents(data)


CLEAN_PROMPT = "local-llm: n/a - code: refactor parser\nresearch: n/a - local repo only\n"


def test_axis1_private_repo_allows_only_configured_paid_provider() -> None:
    doc = _doc_with(
        dlp={"provider_allowlist": {"private": ["local", "claude"]}},
        repos={"acme/priv": {"stage": "development", "data_class": "private"}},
    )
    # Claude allowed on listed private repo when clean
    ok = hooks.check_dispatch(doc, {"model": "sonnet", "prompt": CLEAN_PROMPT}, True, repo=lambda: "acme/priv")
    assert hooks.LOCAL_ONLY not in ok.rules
    assert hooks.decide(ok, "block") == "allow"

    # Codex disallowed on private repo (not in private allowlist)
    codex_denied = hooks.check_dispatch(
        doc, {"model": "gpt-6-sol", "prompt": CLEAN_PROMPT}, True, repo=lambda: "acme/priv"
    )
    assert hooks.LOCAL_ONLY in codex_denied.rules
    assert hooks.decide(codex_denied, "warn") == "deny"

    # Antigravity disallowed on private repo
    agy_denied = hooks.check_dispatch(
        doc,
        {"model": "gemini-4-neon-high", "prompt": CLEAN_PROMPT},
        True,
        repo=lambda: "acme/priv",
        client="antigravity-cli",
    )
    assert hooks.LOCAL_ONLY in agy_denied.rules
    assert hooks.decide(agy_denied, "warn") == "deny"


def test_axis1_unclassified_unbound_and_secrets_never_use_private_cloud_allowlist() -> None:
    doc = _doc_with(
        dlp={"provider_allowlist": {"private": ["local", "claude"]}},
        repos={"acme/priv": {"stage": "development", "data_class": "private"}},
    )
    # Unbound session (no repo, no --data-class) -> fail closed even though private allows claude
    unbound = hooks.check_dispatch(doc, {"model": "sonnet", "prompt": CLEAN_PROMPT}, True)
    assert hooks.LOCAL_ONLY in unbound.rules and hooks.decide(unbound, "warn") == "deny"

    # Unlisted repo -> fail closed even though private allows claude
    unlisted = hooks.check_dispatch(doc, {"model": "sonnet", "prompt": CLEAN_PROMPT}, True, repo=lambda: "acme/other")
    assert hooks.LOCAL_ONLY in unlisted.rules and hooks.decide(unlisted, "warn") == "deny"

    # Secret shape inside listed private repo -> ALWAYS_BLOCK
    secret_brief = CLEAN_PROMPT + "token=ghp_" + "x" * 36
    secret = hooks.check_dispatch(doc, {"model": "sonnet", "prompt": secret_brief}, True, repo=lambda: "acme/priv")
    assert hooks.LOCAL_ONLY in secret.rules and hooks.decide(secret, "warn") == "deny"

    # Private term match inside listed private repo -> ALWAYS_BLOCK
    term = (re.compile(r"internal-codename-42"),)
    priv_term = hooks.check_dispatch(
        doc,
        {"model": "sonnet", "prompt": CLEAN_PROMPT + "see internal-codename-42"},
        True,
        repo=lambda: "acme/priv",
        terms=term,
    )
    assert hooks.LOCAL_ONLY in priv_term.rules and hooks.decide(priv_term, "warn") == "deny"

    # Prompt header downgrading private -> sensitive -> ALWAYS_BLOCK
    downgraded = hooks.check_dispatch(
        doc,
        {"model": "sonnet", "prompt": "data-class: sensitive\n" + CLEAN_PROMPT},
        True,
        repo=lambda: "acme/priv",
    )
    assert hooks.LOCAL_ONLY in downgraded.rules and hooks.decide(downgraded, "warn") == "deny"


def test_axis1_restricted_public_allowlist_blocks_disallowed_and_unknown_models() -> None:
    doc = _doc_with(
        dlp={"provider_allowlist": {"public": ["local", "codex"]}},
        repos={"acme/pub": {"stage": "development", "data_class": "public"}},
    )
    # Claude disallowed on public when removed from allowlist
    denied = hooks.check_dispatch(doc, {"model": "sonnet", "prompt": CLEAN_PROMPT}, True, repo=lambda: "acme/pub")
    assert hooks.LOCAL_ONLY in denied.rules and hooks.decide(denied, "warn") == "deny"

    # Unknown model also triggers LOCAL_ONLY when public does not allow all providers
    unknown = hooks.check_dispatch(
        doc, {"model": "mystery-model", "prompt": CLEAN_PROMPT}, True, repo=lambda: "acme/pub"
    )
    assert hooks.LOCAL_ONLY in unknown.rules and hooks.UNKNOWN_MODEL in unknown.rules

    # Codex allowed
    allowed = hooks.check_dispatch(doc, {"model": "gpt-6-sol", "prompt": CLEAN_PROMPT}, True, repo=lambda: "acme/pub")
    assert hooks.LOCAL_ONLY not in allowed.rules and hooks.decide(allowed, "block") == "allow"


def test_axis2_per_class_rule_strictness_off_warn_block_and_immutable_protection() -> None:
    doc = _doc_with(
        dlp={
            "rule_strictness": {
                "public": {"no-local-step": "warn", "research-route": "off"},
                "internal": {"no-local-step": "block"},
            }
        },
        repos={
            "acme/pub": {"stage": "development", "data_class": "public"},
            "acme/int": {"stage": "development", "data_class": "internal"},
        },
    )
    missing_local_research = "check against vendor page for feature X"

    # Public: no-local-step downgraded to warn (even in block mode), research-route turned off
    pub = hooks.check_dispatch(
        doc,
        {"model": "sonnet", "prompt": missing_local_research, "subagent_type": "implementer"},
        True,
        repo=lambda: "acme/pub",
    )
    assert hooks.NO_LOCAL_STEP in pub.rules
    assert hooks.RESEARCH_ROUTE not in pub.rules
    assert hooks.decide(pub, "block") == "warn"

    # Internal: no-local-step upgraded to block (even in warn mode), research-route stays active
    internal = hooks.check_dispatch(
        doc,
        {"model": "sonnet", "prompt": missing_local_research, "subagent_type": "implementer"},
        True,
        repo=lambda: "acme/int",
    )
    assert hooks.NO_LOCAL_STEP in internal.rules
    assert hooks.RESEARCH_ROUTE in internal.rules
    assert hooks.decide(internal, "warn") == "deny"

    # Defense in depth: even a manually forged dlp_warn_rules cannot weaken ALWAYS_BLOCK
    forged = hooks.Verdict(
        (hooks.LOCAL_ONLY,),
        ("blocked",),
        "sonnet",
        False,
        False,
        dlp_warn_rules=(hooks.LOCAL_ONLY,),
    )
    assert hooks.decide(forged, "warn") == "deny"
    assert hooks.decide(forged, "block") == "deny"


def test_axis3_sub_repo_path_overrides_in_check_dispatch(tmp_path: Path) -> None:
    repo = tmp_path / "mixed"
    (repo / "assets" / "public").mkdir(parents=True)
    (repo / "assets" / "public" / "logo.png").write_bytes(b"png")
    (repo / "ops").mkdir()
    (repo / "ops" / "deploy.sh").write_text("echo ok\n", encoding="utf-8")
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    (repo / "assets" / "public" / "link.png").symlink_to(outside)
    priv_src = repo / "ops" / "secret.txt"
    priv_src.write_text("secret", encoding="utf-8")
    os.link(priv_src, repo / "assets" / "public" / "hardlink.png")

    doc = _doc_with(
        repos={
            "acme/mixed": {
                "stage": "development",
                "data_class": "private",
                "private_paths": ["ops/**"],
                "sensitive_paths": ["ops/secret*"],
                "public_paths": ["assets/public/**"],
            },
            "acme/pub": {
                "stage": "development",
                "data_class": "public",
                "private_paths": ["ops/**"],
            },
        }
    )

    # Public repo touching private_paths -> downgraded to private -> LOCAL_ONLY
    pub_down = hooks.check_dispatch(
        doc,
        {"model": "sonnet", "prompt": CLEAN_PROMPT},
        True,
        repo=lambda: "acme/pub",
        target_paths=["ops/deploy.sh"],
        repo_root=repo,
    )
    assert hooks.LOCAL_ONLY in pub_down.rules and hooks.decide(pub_down, "warn") == "deny"

    # Private repo touching verified regular single-link public_paths asset -> allowed
    pub_asset = hooks.check_dispatch(
        doc,
        {"model": "sonnet", "prompt": CLEAN_PROMPT},
        True,
        repo=lambda: "acme/mixed",
        target_paths=["assets/public/logo.png"],
        repo_root=repo,
    )
    assert hooks.LOCAL_ONLY not in pub_asset.rules and hooks.decide(pub_asset, "block") == "allow"

    # Prompt header downgrade overrides public_paths back to private -> LOCAL_ONLY
    asset_down = hooks.check_dispatch(
        doc,
        {"model": "sonnet", "prompt": "data-class: private\n" + CLEAN_PROMPT},
        True,
        repo=lambda: "acme/mixed",
        target_paths=["assets/public/logo.png"],
        repo_root=repo,
    )
    assert hooks.LOCAL_ONLY in asset_down.rules and hooks.decide(asset_down, "warn") == "deny"

    # Prompt header data-class: public NEVER upgrades private repo without valid public_paths match
    forged_up = hooks.check_dispatch(
        doc,
        {"model": "sonnet", "prompt": "data-class: public\n" + CLEAN_PROMPT},
        True,
        repo=lambda: "acme/mixed",
        target_paths=["ops/deploy.sh"],
        repo_root=repo,
    )
    assert hooks.LOCAL_ONLY in forged_up.rules and hooks.decide(forged_up, "warn") == "deny"

    # Symlink, hardlink, and traversal inside target_paths -> fail closed LOCAL_ONLY
    for hostile in ("assets/public/link.png", "assets/public/hardlink.png", "../outside.txt"):
        blocked = hooks.check_dispatch(
            doc,
            {"model": "sonnet", "prompt": CLEAN_PROMPT},
            True,
            repo=lambda: "acme/mixed",
            target_paths=[hostile],
            repo_root=repo,
        )
        assert hooks.LOCAL_ONLY in blocked.rules and hooks.decide(blocked, "warn") == "deny", hostile

    # Explicit CLI --data-class private is NEVER upgraded by public_paths
    cli_priv = hooks.check_dispatch(
        doc,
        {"model": "sonnet", "prompt": CLEAN_PROMPT},
        True,
        repo=lambda: "acme/mixed",
        data_class="private",
        target_paths=["assets/public/logo.png"],
        repo_root=repo,
    )
    assert hooks.LOCAL_ONLY in cli_priv.rules and hooks.decide(cli_priv, "warn") == "deny"


@pytest.mark.parametrize("default_cls", ["private", "sensitive"])
def test_session_message_reflects_configured_default_data_class_when_unbound(default_cls: str) -> None:
    doc = _doc_with(dlp={"default_data_class": default_cls})
    msg = hooks.session_message(doc, {"reachable": True})
    assert f"Repo policy: unbound (fail-closed data_class={default_cls})" in msg
    assert "Cloud dispatch blocked" in msg
    assert "read_file, read-only git or llm-local directly" in msg


@pytest.mark.parametrize("data_class", ["public", "internal", "private", "sensitive"])
def test_session_message_guides_local_work_only_when_cloud_blocked(data_class: str) -> None:
    doc = _doc_with(repos={"acme/app": {"stage": "development", "data_class": data_class}})
    msg = hooks.session_message(doc, {"reachable": True}, bound_repo="acme/app")
    blocked = data_class in ("private", "sensitive")
    assert ("Cloud dispatch blocked" in msg) is blocked
    assert ("read_file, read-only git or llm-local directly" in msg) is blocked


@pytest.mark.parametrize(
    ("data_class", "providers", "blocked"),
    [
        ("internal", ["local"], True),
        ("private", ["local", "claude"], False),
    ],
)
def test_session_message_respects_provider_policy(data_class: str, providers: list[str], blocked: bool) -> None:
    doc = _doc_with(
        dlp={"provider_allowlist": {data_class: providers}},
        repos={"acme/app": {"stage": "development", "data_class": data_class}},
    )
    msg = hooks.session_message(doc, {"reachable": True}, bound_repo="acme/app")
    assert ("Cloud dispatch blocked" in msg) is blocked
    assert "read_file, read-only git or llm-local directly" in msg
    assert ("Prefer local inspection" in msg) is not blocked


@pytest.mark.parametrize("repo", [None, "acme/app"])
def test_local_only_reason_is_short_and_actionable(repo: str | None) -> None:
    doc = _doc_with(repos={"acme/app": {"stage": "development", "data_class": "private"}})
    verdict = hooks.check_dispatch(doc, {"model": "sonnet", "prompt": CLEAN_PROMPT}, True, repo=lambda: repo)
    reason = verdict.reasons[verdict.rules.index(hooks.LOCAL_ONLY)]
    assert len(reason) <= 200
    assert ("unbound" if repo is None else "claude") in reason
    assert "data_class=private" in reason and "stay local" in reason
    assert "read_file, read-only git or llm-local directly" in reason
    assert "agents.yaml" in reason and "--data-class" in reason and "prompt headers cannot upgrade" in reason.lower()


@pytest.mark.parametrize("model", ["sonnet", "unknown-model"])
def test_combined_denial_displays_local_route_and_read_only_marker_before_clipping(model: str) -> None:
    doc = _doc_with(repos={"acme/app": {"stage": "development", "data_class": "private"}})
    verdict = hooks.check_dispatch(
        doc,
        {"model": model, "subagent_type": "Explore", "prompt": "issue: n/a\nInspect the parser."},
        True,
        repo=lambda: "acme/app",
        resolve=lambda _: "open",
        client="claude-code",
    )
    assert {hooks.LOCAL_ONLY, hooks.NO_LOCAL_STEP, hooks.NO_ISSUE}.issubset(verdict.rules)
    assert (hooks.UNKNOWN_MODEL in verdict.rules) is (model == "unknown-model")
    output = json.loads(hooks.guard_output(hooks.decide(verdict, "block"), verdict))
    reason = output["hookSpecificOutput"]["permissionDecisionReason"]
    assert "llm-local directly" in reason[:500]
    assert "issue: n/a - read-only inspection" in reason[:500]
    assert all(part in reason for part in verdict.reasons)


def test_f1_unmapped_agent_kind_and_restricted_unknown_model_fail_closed_in_warn_mode() -> None:
    """F1 regression: an agent with an unmapped kind fails closed with LOCAL_ONLY even on a public repo."""
    import dataclasses

    from safo.agentsfile import Agent

    doc = _doc_with(repos={"acme/pub": {"stage": "development", "data_class": "public"}})
    weird_agent = Agent("custom-llm", "Custom", "unmapped-kind", "role", "custom-model-1")
    doc_weird = dataclasses.replace(doc, agents=(*doc.agents, weird_agent))
    verdict = hooks.check_dispatch(
        doc_weird, {"model": "custom-model-1", "prompt": CLEAN_PROMPT}, True, repo=lambda: "acme/pub"
    )
    assert hooks.LOCAL_ONLY in verdict.rules
    assert hooks.decide(verdict, "warn") == "deny"

    # Unknown model on internal repo fails closed with LOCAL_ONLY even in warn mode
    doc_int = _doc_with(repos={"acme/int": {"stage": "development", "data_class": "internal"}})
    unknown_int = hooks.check_dispatch(
        doc_int, {"model": "mystery-model", "prompt": CLEAN_PROMPT}, True, repo=lambda: "acme/int"
    )
    assert hooks.LOCAL_ONLY in unknown_int.rules
    assert hooks.decide(unknown_int, "warn") == "deny"

    # R2-1 regression: unregistered claude-* prefix model fails closed on private repo allowing claude
    doc_priv_claude = _doc_with(
        dlp={"provider_allowlist": {"private": ["local", "claude"]}},
        repos={"acme/priv": {"stage": "development", "data_class": "private"}},
    )
    unreg_priv = hooks.check_dispatch(
        doc_priv_claude,
        {"model": "claude-unregistered", "prompt": CLEAN_PROMPT},
        True,
        repo=lambda: "acme/priv",
    )
    assert hooks.LOCAL_ONLY in unreg_priv.rules
    assert hooks.UNKNOWN_MODEL in unreg_priv.rules
    assert hooks.decide(unreg_priv, "warn") == "deny"

    # R2-1 regression: unregistered claude-* prefix model fails closed on restricted public allowlist allowing claude
    doc_pub_claude = _doc_with(
        dlp={"provider_allowlist": {"public": ["local", "claude"]}},
        repos={"acme/pub": {"stage": "development", "data_class": "public"}},
    )
    unreg_pub = hooks.check_dispatch(
        doc_pub_claude,
        {"model": "claude-unregistered", "prompt": CLEAN_PROMPT},
        True,
        repo=lambda: "acme/pub",
    )
    assert hooks.LOCAL_ONLY in unreg_pub.rules
    assert hooks.UNKNOWN_MODEL in unreg_pub.rules
    assert hooks.decide(unreg_pub, "warn") == "deny"


def test_f3_and_f4_directory_and_bare_string_target_paths_blocked(tmp_path: Path) -> None:
    """F3/F4 regressions: directory on public_paths stays private; bare string target_paths fails closed."""
    repo = tmp_path / "mixed"
    (repo / "assets" / "public").mkdir(parents=True)
    (repo / "assets" / "public" / "secret.key").write_text("secret", encoding="utf-8")
    doc = _doc_with(
        repos={
            "acme/mixed": {
                "stage": "development",
                "data_class": "private",
                "sensitive_paths": ["**/*.key"],
                "public_paths": ["assets/public/**"],
            },
            "acme/pub": {
                "stage": "development",
                "data_class": "public",
                "private_paths": ["ops/**"],
            },
        }
    )
    # Passing directory "assets/public" must NOT relax private repo to public
    dir_verdict = hooks.check_dispatch(
        doc,
        {"model": "sonnet", "prompt": CLEAN_PROMPT},
        True,
        repo=lambda: "acme/mixed",
        target_paths=["assets/public"],
        repo_root=repo,
    )
    assert hooks.LOCAL_ONLY in dir_verdict.rules and hooks.decide(dir_verdict, "warn") == "deny"

    # Passing a bare string as target_paths must fail closed (str is a Sequence[str])
    str_verdict = hooks.check_dispatch(
        doc,
        {"model": "sonnet", "prompt": CLEAN_PROMPT},
        True,
        repo=lambda: "acme/pub",
        target_paths="ops/secret.md",
        repo_root=repo,
    )
    assert hooks.LOCAL_ONLY in str_verdict.rules and hooks.decide(str_verdict, "warn") == "deny"


def test_f6_pace_route_error_denies_even_in_warn_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    """F6 regression: internal error in pace routing fails closed to deny in warn mode even if rule is off."""
    doc = _doc_with(
        dlp={"rule_strictness": {"public": {"pace-route": "off"}}},
        repos={"acme/pub": {"stage": "development", "data_class": "public"}},
    )

    def _boom(*_args: object, **_kwargs: object) -> list[tuple[str, str]]:
        raise RuntimeError("pace check crashed")

    monkeypatch.setattr(paceroute, "route_findings", _boom)
    verdict = hooks.check_dispatch(doc, {"model": "sonnet", "prompt": CLEAN_PROMPT}, True, repo=lambda: "acme/pub")
    assert verdict.pace_route_error is True
    assert paceroute.PACE_ROUTE in verdict.rules
    assert hooks.decide(verdict, "warn") == "deny"
    assert hooks.decide(verdict, "block") == "deny"


def test_f7_prompt_private_downgrade_honors_axis1_allowlist_and_blocks_disallowed() -> None:
    """F7 contract: prompt data-class: private downgrades public repo to private and checks private allowlist."""
    # Default config (private: [local]): prompt data-class: private denies claude even in warn mode
    default_doc = _doc_with(repos={"acme/pub": {"stage": "development", "data_class": "public"}})
    default_verdict = hooks.check_dispatch(
        default_doc,
        {"model": "sonnet", "prompt": "data-class: private\n" + CLEAN_PROMPT},
        True,
        repo=lambda: "acme/pub",
    )
    assert hooks.LOCAL_ONLY in default_verdict.rules and hooks.decide(default_verdict, "warn") == "deny"

    # Custom Axis 1 config (private: [local, claude]): clean claude allowed, codex and sensitive denied
    custom_doc = _doc_with(
        dlp={"provider_allowlist": {"private": ["local", "claude"]}},
        repos={"acme/pub": {"stage": "development", "data_class": "public"}},
    )
    claude_ok = hooks.check_dispatch(
        custom_doc,
        {"model": "sonnet", "prompt": "data-class: private\n" + CLEAN_PROMPT},
        True,
        repo=lambda: "acme/pub",
    )
    assert hooks.LOCAL_ONLY not in claude_ok.rules and hooks.decide(claude_ok, "block") == "allow"

    codex_blocked = hooks.check_dispatch(
        custom_doc,
        {"model": "gpt-6-sol", "prompt": "data-class: private\n" + CLEAN_PROMPT},
        True,
        repo=lambda: "acme/pub",
    )
    assert hooks.LOCAL_ONLY in codex_blocked.rules and hooks.decide(codex_blocked, "warn") == "deny"

    sens_blocked = hooks.check_dispatch(
        custom_doc,
        {"model": "sonnet", "prompt": "data-class: sensitive\n" + CLEAN_PROMPT},
        True,
        repo=lambda: "acme/pub",
    )
    assert hooks.LOCAL_ONLY in sens_blocked.rules and hooks.decide(sens_blocked, "warn") == "deny"


def test_copilot_regressions_classifier_public_paths_gemini_free_and_dispatch_cli_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Covers PR #1322 Copilot review findings: classifier wiring, public_paths-only binding,
    canonical gemini-free id without limits.free_tier, and dispatch-check CLI default=None."""
    import argparse
    import dataclasses

    from safo.agentsfile import Agent
    from safo.modes import dispatch_check
    from safo.ollama import Probe

    # 1. dlp.classifier enabled + on_unavailable=fail_closed / prompt_owner blocks check_dispatch
    doc_fc = _doc_with(
        dlp={
            "classifier": {
                "enabled": True,
                "endpoints": ["instance-a"],
                "on_unavailable": "fail_closed",
            }
        },
        repos={"acme/pub": {"stage": "development", "data_class": "public"}},
    )
    blocked_unknown = hooks.check_dispatch(
        doc_fc, {"model": "sonnet", "prompt": CLEAN_PROMPT}, True, repo=lambda: "acme/pub"
    )
    assert hooks.LOCAL_ONLY in blocked_unknown.rules and hooks.decide(blocked_unknown, "warn") == "deny"

    ready_probes = {"instance-a": Probe("instance-a", "http://ollama.lan:11434", True)}
    ready_ok = hooks.check_dispatch(
        doc_fc,
        {"model": "sonnet", "prompt": CLEAN_PROMPT},
        True,
        repo=lambda: "acme/pub",
        classifier_probes=ready_probes,
    )
    assert hooks.LOCAL_ONLY not in ready_ok.rules and hooks.decide(ready_ok, "block") == "allow"

    # 2. Repo with only public_paths configured still requires repo binding when target_paths supplied
    doc_pub_only = _doc_with(
        repos={"acme/mixed": {"stage": "development", "data_class": "private", "public_paths": ["assets/public/**"]}}
    )
    unbound_pub = hooks.check_dispatch(
        doc_pub_only,
        {"model": "sonnet", "prompt": CLEAN_PROMPT},
        True,
        data_class="public",
        target_paths=["src/app.py"],
    )
    assert hooks.LOCAL_ONLY in unbound_pub.rules and hooks.decide(unbound_pub, "warn") == "deny"

    # 3. Canonical id="gemini" without limits.free_tier still resolves as gemini-free (blocked on internal)
    doc_base = _doc_with(repos={"acme/int": {"stage": "development", "data_class": "internal"}})
    bare_gemini = Agent("gemini", "Gemini", "gemini", "research", "gemini-2.5-flash")
    doc_gem = dataclasses.replace(
        doc_base, agents=tuple(bare_gemini if a.id == "gemini" else a for a in doc_base.agents)
    )
    gem_int = hooks.check_dispatch(
        doc_gem,
        {"model": "gemini-2.5-flash", "prompt": CLEAN_PROMPT},
        True,
        repo=lambda: "acme/int",
        client="antigravity-cli",
    )
    assert hooks.LOCAL_ONLY in gem_int.rules and hooks.decide(gem_int, "warn") == "deny"

    # 4. safo dispatch-check parser leaves --data-class unset (None) by default so policy default applies
    parser = argparse.ArgumentParser()
    dispatch_check.add_arguments(parser)
    parsed = parser.parse_args(["--client", "claude", "--brief-file", "-"])
    assert parsed.data_class is None

    # 5. doctor._load_agents_safe tolerates programmatic empty argparse.Namespace() and Mock(spec=LocalContext)
    import datetime as dt
    import io
    from unittest.mock import Mock

    from safo.context import LocalContext
    from safo.modes import doctor as doctor_mode

    ctx = LocalContext(
        out=io.StringIO(),
        env={"HOME": str(tmp_path), "SAFO_AGENTS": str(tmp_path / "missing.yaml")},
        now=dt.datetime(2026, 12, 29, tzinfo=dt.UTC),
    )
    loaded, failed = doctor_mode._load_agents_safe(ctx, argparse.Namespace())
    assert loaded is None and failed is True
    mock_ctx = Mock(spec=LocalContext, env={})
    mock_loaded, mock_failed = doctor_mode._load_agents_safe(mock_ctx, argparse.Namespace())
    assert mock_loaded is None and mock_failed is True
    assert monkeypatch is not None


def test_daybreak_r1_f1_unverified_tightening_path_policy_fails_closed_in_check_and_live_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Daybreak R1 Finding 1: repos with private_paths/sensitive_paths fail closed when target_paths are absent."""
    import json

    import yaml

    from hooksdata import dispatch, read_log, set_mode, set_probe
    from hooksdata import hooks as run_hooks

    # 1. check_dispatch: public repo with private_paths + no target_paths -> fail closed private (LOCAL_ONLY)
    doc_priv = _doc_with(
        repos={"acme/pub": {"stage": "development", "data_class": "public", "private_paths": ["ops/**"]}},
    )
    v_default = hooks.check_dispatch(
        doc_priv, {"model": "sonnet", "prompt": CLEAN_PROMPT + "Read ops/plan.md"}, True, repo=lambda: "acme/pub"
    )
    assert hooks.LOCAL_ONLY in v_default.rules and hooks.decide(v_default, "warn") == "deny"
    assert any("private_paths" in r for r in v_default.reasons)

    # Custom private allowlist [local, claude]: omitting target_paths still fails closed (confined=False)
    doc_custom = _doc_with(
        dlp={"provider_allowlist": {"private": ["local", "claude"]}},
        repos={"acme/pub": {"stage": "development", "data_class": "public", "private_paths": ["ops/**"]}},
    )
    v_codex = hooks.check_dispatch(
        doc_custom, {"model": "gpt-6-sol", "prompt": CLEAN_PROMPT}, True, repo=lambda: "acme/pub"
    )
    assert hooks.LOCAL_ONLY in v_codex.rules and hooks.decide(v_codex, "warn") == "deny"
    v_claude = hooks.check_dispatch(
        doc_custom, {"model": "sonnet", "prompt": CLEAN_PROMPT}, True, repo=lambda: "acme/pub"
    )
    assert hooks.LOCAL_ONLY in v_claude.rules and hooks.decide(v_claude, "warn") == "deny"

    # sensitive_paths without target_paths -> fail closed sensitive even when private allows claude
    doc_sens = _doc_with(
        dlp={"provider_allowlist": {"private": ["local", "claude"]}},
        repos={"acme/pub": {"stage": "development", "data_class": "public", "sensitive_paths": ["secrets/**"]}},
    )
    v_sens = hooks.check_dispatch(doc_sens, {"model": "sonnet", "prompt": CLEAN_PROMPT}, True, repo=lambda: "acme/pub")
    assert hooks.LOCAL_ONLY in v_sens.rules and hooks.decide(v_sens, "warn") == "deny"
    assert any("sensitive_paths" in r for r in v_sens.reasons)

    # Providing verified non-matching target_paths allows dispatch on public repo with private_paths
    repo_root = tmp_path / "repo"
    (repo_root / "src").mkdir(parents=True)
    (repo_root / "src" / "app.py").write_text("print('ok')\n", encoding="utf-8")
    v_verified = hooks.check_dispatch(
        doc_priv,
        {"model": "sonnet", "prompt": CLEAN_PROMPT},
        True,
        repo=lambda: "acme/pub",
        target_paths=["src/app.py"],
        repo_root=repo_root,
    )
    assert hooks.LOCAL_ONLY not in v_verified.rules and hooks.decide(v_verified, "block") == "allow"

    # 2. Live guard path (no target_paths supplied by PreToolUse hook) in warn mode still denies
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", tmp_path / "signers")
    monkeypatch.setattr(hooks, "MODEL_REVOKED", tmp_path / "revoked")
    monkeypatch.setattr(hooks, "APPROVAL_POLICY_PATH", tmp_path / "policy")
    set_probe(home, repo="acme/pub")
    set_mode(home, "warn")

    data = copy.deepcopy(agents_dict())
    data["repos"] = {"acme/pub": {"stage": "development", "data_class": "public", "private_paths": ["ops/**"]}}
    agents_path = tmp_path / "agents.yaml"
    agents_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    agents_path.chmod(0o600)

    payload = dispatch(model="sonnet", prompt=CLEAN_PROMPT + "Read ops/plan.md")
    code, out, err = run_hooks("guard", "--agents", str(agents_path), home=home, stdin=payload)
    assert code == 0 and err == ""
    decision = json.loads(out)["hookSpecificOutput"]
    assert decision["permissionDecision"] == "deny"
    assert "private_paths" in decision["permissionDecisionReason"]
    row = read_log(home)[-1]
    assert row["decision"] == "deny" and hooks.LOCAL_ONLY in row["rules"]


def test_daybreak_r1_f2_unknown_and_missing_model_deny_in_warn_mode_live_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Daybreak R1 Finding 2: unknown-model and no-model deny in every guard mode (including warn)."""
    import json

    import yaml

    from hooksdata import dispatch, read_log, set_mode, set_probe
    from hooksdata import hooks as run_hooks

    # 1. check_dispatch + decide in warn mode on listed public repo
    doc = _doc_with(repos={"acme/pub": {"stage": "development", "data_class": "public"}})
    v_unknown = hooks.check_dispatch(
        doc, {"model": "claude-unregistered", "prompt": CLEAN_PROMPT}, True, repo=lambda: "acme/pub"
    )
    assert hooks.UNKNOWN_MODEL in v_unknown.rules and hooks.decide(v_unknown, "warn") == "deny"

    v_missing = hooks.check_dispatch(doc, {"prompt": CLEAN_PROMPT}, True, repo=lambda: "acme/pub")
    assert hooks.NO_MODEL in v_missing.rules and hooks.decide(v_missing, "warn") == "deny"

    # 2. Live guard path in warn mode + token approval mode denies both unknown-model and no-model
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", tmp_path / "signers")
    monkeypatch.setattr(hooks, "MODEL_REVOKED", tmp_path / "revoked")
    monkeypatch.setattr(hooks, "APPROVAL_POLICY_PATH", tmp_path / "policy")
    set_probe(home, repo="acme/pub")
    set_mode(home, "warn")

    data = copy.deepcopy(agents_dict())
    data["repos"] = {"acme/pub": {"stage": "development", "data_class": "public"}}
    agents_path = tmp_path / "agents.yaml"
    agents_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    agents_path.chmod(0o600)

    for model_arg, expected_rule in (("claude-unregistered", hooks.UNKNOWN_MODEL), (None, hooks.NO_MODEL)):
        payload = dispatch(model=model_arg, prompt=CLEAN_PROMPT)
        code, out, err = run_hooks("guard", "--agents", str(agents_path), home=home, stdin=payload)
        assert code == 0 and err == ""
        decision = json.loads(out)["hookSpecificOutput"]
        assert decision["permissionDecision"] == "deny", expected_rule
        row = read_log(home)[-1]
        assert row["decision"] == "deny" and expected_rule in row["rules"], expected_rule


def test_daybreak_r2_1_tightening_paths_fail_closed_without_repo_root_and_block_symlinks_hardlinks_dirs(
    tmp_path: Path,
) -> None:
    """Daybreak R2-1: target_paths under private_paths/sensitive_paths fail closed when repo_root is None
    and reject symlinks, multi-link hardlinks, and directory targets when repo_root is supplied."""
    repo = tmp_path / "repo"
    (repo / "ops").mkdir(parents=True)
    (repo / "src").mkdir(parents=True)
    secret = repo / "ops" / "secret.md"
    secret.write_text("top-secret\n", encoding="utf-8")
    clean = repo / "src" / "app.py"
    clean.write_text("print('ok')\n", encoding="utf-8")
    (repo / "src" / "link").symlink_to(secret)
    os.link(secret, repo / "src" / "alias.py")

    doc_priv = _doc_with(
        dlp={"provider_allowlist": {"private": ["local", "claude"]}},
        repos={"acme/pub": {"stage": "development", "data_class": "public", "private_paths": ["ops/**"]}},
    )
    doc_sens = _doc_with(
        dlp={"provider_allowlist": {"private": ["local", "claude"]}},
        repos={"acme/pub": {"stage": "development", "data_class": "public", "sensitive_paths": ["ops/**"]}},
    )

    # 1. repo_root=None fails closed upfront even on a private_paths match when private allows claude
    for rel_target in ("src/link", "ops/secret.md"):
        no_root_priv = hooks.check_dispatch(
            doc_priv,
            {"model": "sonnet", "prompt": CLEAN_PROMPT},
            True,
            repo=lambda: "acme/pub",
            target_paths=[rel_target],
            repo_root=None,
        )
        assert hooks.LOCAL_ONLY in no_root_priv.rules and hooks.decide(no_root_priv, "warn") == "deny", rel_target

    no_root_sens = hooks.check_dispatch(
        doc_sens,
        {"model": "sonnet", "prompt": CLEAN_PROMPT},
        True,
        repo=lambda: "acme/pub",
        target_paths=["src/app.py"],
        repo_root=None,
    )
    assert hooks.LOCAL_ONLY in no_root_sens.rules and hooks.decide(no_root_sens, "warn") == "deny"

    # 2. With repo_root: symlink, hardlink alias to ops/secret.md, and directory targets (src, ops) all fail closed
    for hostile in ("src/link", "src/alias.py", "src", "ops"):
        blocked = hooks.check_dispatch(
            doc_priv,
            {"model": "sonnet", "prompt": CLEAN_PROMPT},
            True,
            repo=lambda: "acme/pub",
            target_paths=[hostile],
            repo_root=repo,
        )
        assert hooks.LOCAL_ONLY in blocked.rules and hooks.decide(blocked, "warn") == "deny", hostile

    # 3. With repo_root: verified single-link regular non-matching file is allowed
    allowed = hooks.check_dispatch(
        doc_priv,
        {"model": "sonnet", "prompt": CLEAN_PROMPT},
        True,
        repo=lambda: "acme/pub",
        target_paths=["src/app.py"],
        repo_root=repo,
    )
    assert hooks.LOCAL_ONLY not in allowed.rules and hooks.decide(allowed, "block") == "allow"

    # 4. Private repo with both private_paths and sensitive_paths: ops/link without repo_root and
    # directory "ops" with repo_root MUST fail closed to sensitive even when private allows claude
    doc_both = _doc_with(
        dlp={"provider_allowlist": {"private": ["local", "claude"]}},
        repos={
            "acme/both": {
                "stage": "development",
                "data_class": "private",
                "private_paths": ["ops/**"],
                "sensitive_paths": ["ops/secret*"],
            }
        },
    )
    both_no_root = hooks.check_dispatch(
        doc_both,
        {"model": "sonnet", "prompt": CLEAN_PROMPT},
        True,
        repo=lambda: "acme/both",
        target_paths=["ops/link"],
        repo_root=None,
    )
    assert hooks.LOCAL_ONLY in both_no_root.rules and hooks.decide(both_no_root, "warn") == "deny"

    both_dir = hooks.check_dispatch(
        doc_both,
        {"model": "sonnet", "prompt": CLEAN_PROMPT},
        True,
        repo=lambda: "acme/both",
        target_paths=["ops"],
        repo_root=repo,
    )
    assert hooks.LOCAL_ONLY in both_dir.rules and hooks.decide(both_dir, "warn") == "deny"
