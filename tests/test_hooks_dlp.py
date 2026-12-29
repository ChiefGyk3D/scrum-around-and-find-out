# SPDX-License-Identifier: Apache-2.0
"""Dispatch-guard integration and adversarial tests for the 3-axis DLP engine (#1291)."""

from __future__ import annotations

import copy
import os
import re
from pathlib import Path
from typing import Any

import pytest

from agentsdata import agents_dict
from safo import hooks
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
