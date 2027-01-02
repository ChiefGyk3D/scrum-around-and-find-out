# SPDX-License-Identifier: Apache-2.0
"""Unit and adversarial tests for the 3-axis DLP policy engine and data_class drift checks (#1291)."""

from __future__ import annotations

import copy
import io
import os
from pathlib import Path
from typing import Any

import pytest
import yaml

from agentsdata import ROOT, agents_dict
from safo import dispatchcheck, dlp_policy, routing
from safo.agentsfile import load_agents, load_agents_merged, parse_agents
from safo.cli import main
from safo.errors import ConfigError
from safo.modes import doctor as doctor_mode
from safo.ollama import Probe


def _doc() -> dict[str, Any]:
    loaded = agents_dict()
    assert isinstance(loaded, dict)
    return copy.deepcopy(loaded)


# -- Backward compatibility & schema defaults ----------------------------------------------------


def test_default_dlp_policy_preserves_fail_closed_behavior() -> None:
    doc = parse_agents(_doc())
    assert doc.dlp.default_data_class == "private"
    assert doc.dlp.allowed_providers("public") == dlp_policy.VALID_PROVIDERS
    assert doc.dlp.allowed_providers("internal") == (
        "local",
        "claude",
        "codex",
        "antigravity",
        "copilot",
        "chatgpt",
        "kimi-api-overflow",
    )
    assert doc.dlp.allowed_providers("private") == ("local",)
    assert doc.dlp.allowed_providers("sensitive") == ("local",)
    assert doc.dlp.rule_strictness == ()
    assert doc.dlp.classifier == dlp_policy.ClassifierConfig()
    assert doc.repo_setting("acme/unlisted").data_class == "private"
    assert doc.repo_setting("acme/unlisted").data_class_explicit is False


def test_shipped_agents_yaml_loads_with_default_dlp() -> None:
    shipped = load_agents(ROOT / "agents.yaml")
    assert shipped.dlp == dlp_policy.DlpPolicy()


def test_paid_kimi_is_distinct_from_public_only_kimi_and_respects_policy() -> None:
    provider = "kimi-api-overflow"
    policy = dlp_policy.DlpPolicy()
    assert policy.provider_allowed("public", provider)
    assert policy.provider_allowed("internal", provider)
    assert not policy.provider_allowed("internal", "kimi")
    assert not policy.provider_allowed("public", provider, unclassified=True)
    data = _doc()
    data["dlp"] = {"provider_allowlist": {"internal": ["local"]}}
    assert not parse_agents(data).dlp.provider_allowed("internal", provider)
    data["dlp"] = {"provider_allowlist": {"private": [provider]}}
    with pytest.raises(ConfigError, match="requires public or internal"):
        parse_agents(data)
    override = dlp_policy.DlpPolicy(provider_allowlist=(("private", (provider,)),))
    assert not override.provider_allowed("private", provider)


# -- Axis 1: Provider allowlist schema validation ------------------------------------------------


def test_provider_allowlist_custom_private_paid_tiers_accepted() -> None:
    d = _doc()
    d["dlp"] = {
        "default_data_class": "sensitive",
        "provider_allowlist": {
            "public": ["local", "claude", "codex"],
            "internal": ["local", "claude", "codex"],
            "private": ["local", "claude", "codex"],
            "sensitive": ["local"],
        },
    }
    parsed = parse_agents(d)
    assert parsed.dlp.default_data_class == "sensitive"
    assert parsed.dlp.provider_allowed("private", "claude") is True
    assert parsed.dlp.provider_allowed("private", "codex") is True
    assert parsed.dlp.provider_allowed("private", "antigravity") is False
    assert parsed.dlp.provider_allowed("private", "gemini-free") is False
    assert parsed.dlp.provider_allowed("private", "claude", unclassified=True) is False
    assert parsed.dlp.provider_allowed("private", "local", unclassified=True) is True
    assert parsed.dlp.provider_allowed("sensitive", "claude") is False
    assert parsed.dlp.provider_allowed("sensitive", "local") is True
    assert parsed.repo_setting("acme/unlisted").data_class == "sensitive"


@pytest.mark.parametrize("bad_default", ["public", "internal", "secret", "", True, 1])
def test_default_data_class_rejects_non_fail_closed_values(bad_default: object) -> None:
    d = _doc()
    d["dlp"] = {"default_data_class": bad_default}
    with pytest.raises(ConfigError, match=r"dlp\.default_data_class"):
        parse_agents(d)


@pytest.mark.parametrize(
    "cloud", ["claude", "codex", "antigravity", "gemini-free", "kimi", "subq", "openrouter", "copilot"]
)
def test_sensitive_provider_allowlist_rejects_every_cloud_provider(cloud: str) -> None:
    d = _doc()
    d["dlp"] = {"provider_allowlist": {"sensitive": ["local", cloud]}}
    with pytest.raises(ConfigError, match=r"sensitive data_class allows only 'local'"):
        parse_agents(d)


@pytest.mark.parametrize("cls_name", ["internal", "private"])
@pytest.mark.parametrize("pool", ["gemini-free", "kimi", "subq", "openrouter"])
def test_public_only_providers_rejected_on_non_public_classes(cls_name: str, pool: str) -> None:
    d = _doc()
    d["dlp"] = {"provider_allowlist": {cls_name: ["local", pool]}}
    with pytest.raises(ConfigError, match=r"public-only provider"):
        parse_agents(d)


@pytest.mark.parametrize(
    "allowlist,pattern",
    [
        ({"unknown": ["local"]}, r"dlp\.provider_allowlist\.unknown: unknown key"),
        ({"public": []}, r"dlp\.provider_allowlist\.public: needs at least one provider"),
        ({"public": ["local", "local"]}, r"listed twice"),
        ({"public": ["magic-llm"]}, r"is not one of"),
        ({"public": [True]}, r"is not one of"),
        ("local", r"expected a mapping"),
    ],
)
def test_provider_allowlist_rejects_malformed_configs(allowlist: object, pattern: str) -> None:
    d = _doc()
    d["dlp"] = {"provider_allowlist": allowlist}
    with pytest.raises(ConfigError, match=pattern):
        parse_agents(d)


def test_routing_honors_axis1_provider_allowlist() -> None:
    d = _doc()
    d["dlp"] = {
        "provider_allowlist": {
            "private": ["local", "codex"],
        }
    }
    doc = parse_agents(d)
    down = {"instance-a": Probe("instance-a", "http://ollama.lan:11434", False)}
    # research chain is (codex, antigravity), reviewer is (antigravity, codex)
    rec = routing.recommend(doc, "research", {}, down, data_class="private")
    assert rec.agent == "codex"
    assert rec.reviewer is None  # antigravity is disallowed on private
    # sensitive still blocks codex
    sens = routing.recommend(doc, "research", {}, down, data_class="sensitive")
    assert sens.agent is None

    # When non-local-only provider_allowlist excludes every candidate in the chain, why_none cites DLP policy
    d2 = _doc()
    d2["dlp"] = {"provider_allowlist": {"private": ["local", "claude"]}}
    doc2 = parse_agents(d2)
    blocked = routing.recommend(doc2, "research", {}, down, data_class="private")
    assert blocked.agent is None
    assert "dlp.provider_allowlist" in blocked.why
    assert "short of headroom" not in blocked.why


# -- Axis 2: Per-class rule strictness & immutable ALWAYS_BLOCK invariants -----------------------


@pytest.mark.parametrize("rule_id", sorted(dlp_policy.IMMUTABLE_BLOCK_RULES))
@pytest.mark.parametrize("level", ["warn", "off"])
def test_immutable_rules_cannot_be_downgraded_in_schema(rule_id: str, level: str) -> None:
    d = _doc()
    d["dlp"] = {"rule_strictness": {"public": {rule_id: level}}}
    with pytest.raises(ConfigError, match=r"immutable rule .* cannot be downgraded"):
        parse_agents(d)


def test_immutable_rule_explicit_block_allowed_and_always_returns_block() -> None:
    d = _doc()
    d["dlp"] = {
        "rule_strictness": {
            "public": {"local-only": "block", "research-route": "off", "no-local-step": "warn"},
            "internal": {"no-local-step": "block"},
        }
    }
    parsed = parse_agents(d)
    assert parsed.dlp.strictness_for("public", "local-only") == "block"
    assert parsed.dlp.strictness_for("public", "secret-shape") == "block"
    assert parsed.dlp.strictness_for("public", "research-route") == "off"
    assert parsed.dlp.strictness_for("public", "no-local-step") == "warn"
    assert parsed.dlp.strictness_for("internal", "no-local-step") == "block"
    assert parsed.dlp.strictness_for("private", "research-route") is None


@pytest.mark.parametrize(
    "strictness,pattern",
    [
        ({"public": {"invented-rule": "warn"}}, r"unknown key"),
        ({"public": {"no-local-step": "allow"}}, r"is not one of block, warn, off"),
        ({"public": {"no-local-step": True}}, r"is not one of block, warn, off"),
        ({"secret": {"no-local-step": "warn"}}, r"unknown key"),
    ],
)
def test_rule_strictness_rejects_unknown_rules_and_bad_enums(strictness: object, pattern: str) -> None:
    d = _doc()
    d["dlp"] = {"rule_strictness": strictness}
    with pytest.raises(ConfigError, match=pattern):
        parse_agents(d)


def test_dlp_rejects_unknown_top_level_key() -> None:
    d = _doc()
    d["dlp"] = {"unknown_axis": True}
    with pytest.raises(ConfigError, match=r"dlp\.unknown_axis: unknown key"):
        parse_agents(d)


@pytest.mark.parametrize(
    "yaml_block",
    [
        "dlp:\n  default_data_class: private\n  default_data_class: sensitive\n",
        "dlp:\n  provider_allowlist:\n    private: [local]\n    private: [local, claude]\n",
        "dlp:\n  rule_strictness:\n    public:\n      no-local-step: block\n      no-local-step: off\n",
    ],
    ids=["dup-default", "dup-allowlist", "dup-strictness"],
)
def test_duplicate_yaml_keys_inside_dlp_are_rejected(tmp_path: Path, yaml_block: str) -> None:
    from agentsdata import write_agents

    base = write_agents(tmp_path / "agents.yaml")
    local = tmp_path / "agents.local.yaml"
    local.write_text(yaml_block, encoding="utf-8")
    local.chmod(0o600)
    with pytest.raises(ConfigError, match="duplicate key"):
        load_agents_merged(base, local)


# -- Axis 3: Sub-repo path overrides, glob validation, and confinement ---------------------------


@pytest.mark.parametrize(
    "bad_glob",
    [
        "../secret.txt",
        "docs/../secret.txt",
        "docs/..",
        "./docs/a.md",
        "docs/./a.md",
        "/etc/passwd",
        "~/private.txt",
        "C:/Windows/System32",
        "docs\\secret.txt",
        "docs//a.md",
        "docs/",
        " docs/a.md",
        "docs/a.md ",
        "docs/a\x00b.md",
        "docs/a\nb.md",
        "docs/\u202ea.md",
        "docs/\uff0e\uff0e/a.md",
        "docs/\uff0fa.md",
        "docs/a**b/*.md",
        "docs/***/a.md",
        "docs/[unclosed.md",
        "docs/[].md",
        "docs/[!].md",
        "docs/]bad.md",
        "**/**/**/**/**/too-many.md",
        "a/" + "*?" * 10 + ".md",
        "a/" * 33 + "b.md",
        "a" * 257,
    ],
)
def test_repo_path_globs_reject_hostile_and_malformed_patterns(bad_glob: str) -> None:
    d = _doc()
    d["repos"] = {"acme/app": {"stage": "development", "data_class": "public", "private_paths": [bad_glob]}}
    with pytest.raises(ConfigError, match=r"repos\.acme/app\.private_paths\[0\]"):
        parse_agents(d)


@pytest.mark.parametrize(
    "bad_public_glob",
    [
        "**",
        "**/*",
        "*",
        "*.md",
        "assets*/public.png",
        "[a-z]*/file.png",
        ".git/**",
        ".ssh/id_ed25519",
        ".env",
        "assets/.env.local",
        "docs/secrets/**",
        "docs/credentials/key.json",
    ],
)
def test_public_paths_reject_catchall_and_sensitive_segments(bad_public_glob: str) -> None:
    d = _doc()
    d["repos"] = {"acme/app": {"stage": "development", "data_class": "private", "public_paths": [bad_public_glob]}}
    with pytest.raises(ConfigError, match=r"repos\.acme/app\.public_paths\[0\]"):
        parse_agents(d)


def test_sensitive_repo_cannot_declare_public_paths() -> None:
    d = _doc()
    d["repos"] = {
        "acme/vault": {
            "stage": "production",
            "data_class": "sensitive",
            "public_paths": ["assets/public/**"],
        }
    }
    with pytest.raises(ConfigError, match=r"sensitive repository cannot declare public_paths"):
        parse_agents(d)


def test_duplicate_and_over_cap_repo_paths_rejected() -> None:
    d = _doc()
    d["repos"] = {"acme/app": {"stage": "development", "data_class": "public", "private_paths": ["ops/**", "ops/**"]}}
    with pytest.raises(ConfigError, match="duplicate pattern"):
        parse_agents(d)

    d = _doc()
    d["repos"] = {
        "acme/app": {
            "stage": "development",
            "data_class": "public",
            "private_paths": [f"dir{i}/**" for i in range(dlp_policy.MAX_PATH_PATTERNS + 1)],
        }
    }
    with pytest.raises(ConfigError, match=f"at most {dlp_policy.MAX_PATH_PATTERNS}"):
        parse_agents(d)


def test_glob_match_is_segment_aware() -> None:
    assert dlp_policy.glob_match("assets/logo.png", "assets/*.png") is True
    assert dlp_policy.glob_match("assets/sub/logo.png", "assets/*.png") is False
    assert dlp_policy.glob_match("assets/logo.png", "assets/**/*.png") is True
    assert dlp_policy.glob_match("assets/sub/deep/logo.png", "assets/**/*.png") is True
    assert dlp_policy.glob_match("ops/runbook.md", "ops/**") is True
    assert dlp_policy.glob_match("other/ops/runbook.md", "ops/**") is False


def test_path_classification_precedence_and_confinement(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "assets" / "public").mkdir(parents=True)
    (repo / "assets" / "public" / "banner.png").write_bytes(b"png")
    (repo / "assets" / "public" / "secret.key").write_bytes(b"key")
    (repo / "ops").mkdir()
    (repo / "ops" / "notes.md").write_text("private", encoding="utf-8")

    policy = dlp_policy.PathPolicy(
        private_paths=("ops/**", "assets/public/private-*"),
        sensitive_paths=("**/*.key",),
        public_paths=("assets/public/**",),
    )

    # Public asset in private repo with real repo_root -> public
    ok = dlp_policy.classify_path("private", policy, "assets/public/banner.png", repo_root=repo)
    assert ok.data_class == "public" and ok.confined is True and ok.matched_rule == "public_paths"

    # F3 regression: directory matching public_paths ("assets/public/**") or non-existent target NEVER relaxes
    pub_only = dlp_policy.PathPolicy(public_paths=("assets/public/**",))
    dir_pub_only = dlp_policy.classify_path("private", pub_only, "assets/public", repo_root=repo)
    assert dir_pub_only.data_class == "private" and dir_pub_only.matched_rule == "public-paths-requires-regular-file"
    # With sensitive_paths configured, a directory target fails closed to sensitive (may contain **/*.key)
    dir_res = dlp_policy.classify_path("private", policy, "assets/public", repo_root=repo)
    assert dir_res.data_class == "sensitive" and dir_res.confined is False
    missing_res = dlp_policy.classify_path("private", policy, "assets/public/not-created.png", repo_root=repo)
    assert missing_res.data_class == "private" and missing_res.matched_rule == "public-paths-requires-regular-file"

    # Without repo_root, public_paths never relaxes private repo and tightening paths fail closed
    no_root = dlp_policy.classify_path("private", policy, "assets/public/banner.png", repo_root=None)
    assert no_root.data_class == "sensitive" and no_root.confined is False
    no_root_pub = dlp_policy.classify_path("private", pub_only, "assets/public/banner.png", repo_root=None)
    assert no_root_pub.data_class == "private" and no_root_pub.confined is True

    # sensitive_paths beats public_paths
    sens = dlp_policy.classify_path("private", policy, "assets/public/secret.key", repo_root=repo)
    assert sens.data_class == "sensitive" and sens.matched_rule == "sensitive_paths"

    # private_paths beats public_paths
    priv = dlp_policy.classify_path("private", policy, "assets/public/private-draft.txt", repo_root=repo)
    assert priv.data_class == "private" and priv.matched_rule == "private_paths"

    # Mixed target paths: strictest wins
    mixed = dlp_policy.classify_paths("private", policy, ["assets/public/banner.png", "ops/notes.md"], repo_root=repo)
    assert mixed.data_class == "private" and mixed.confined is True

    # Without repo_root, any tightening path policy fails closed upfront (confined=False) before glob matching
    sens_unverified = dlp_policy.classify_path("public", policy, "ops/notes.md", repo_root=None)
    assert sens_unverified.data_class == "sensitive" and sens_unverified.confined is False
    unverified = dlp_policy.classify_path("public", policy, "src/link", repo_root=None)
    assert unverified.data_class == "sensitive" and unverified.confined is False
    priv_only = dlp_policy.PathPolicy(private_paths=("ops/**",))
    down = dlp_policy.classify_path("public", priv_only, "ops/notes.md", repo_root=None)
    assert down.data_class == "private" and down.confined is False and down.matched_rule == "unverified-private_paths"
    unverified_priv = dlp_policy.classify_path("public", priv_only, "src/link", repo_root=None)
    assert unverified_priv.data_class == "private" and unverified_priv.confined is False
    # With repo_root, matching regular file downgrades cleanly while directory "ops" fails closed upfront
    down_verified = dlp_policy.classify_path("public", priv_only, "ops/notes.md", repo_root=repo)
    assert down_verified.data_class == "private" and down_verified.confined is True
    assert down_verified.matched_rule == "private_paths"
    ops_dir = dlp_policy.classify_path("public", priv_only, "ops", repo_root=repo)
    assert ops_dir.data_class == "sensitive" and ops_dir.confined is False


def test_path_confinement_blocks_symlinks_hardlinks_fifos_and_traversal(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    (repo / "assets" / "public").mkdir(parents=True)
    outside.mkdir()
    secret_file = outside / "secret.txt"
    secret_file.write_text("top-secret", encoding="utf-8")

    # 1. Symlink file inside public_paths pointing outside repo
    sym_file = repo / "assets" / "public" / "escape.png"
    sym_file.symlink_to(secret_file)

    # 2. Symlink directory ancestor pointing outside repo
    sym_dir = repo / "assets" / "linkdir"
    sym_dir.symlink_to(outside)

    # 3. Hardlink inside public_paths aliasing private file
    private_src = repo / "private-data.txt"
    private_src.write_text("private", encoding="utf-8")
    hard_target = repo / "assets" / "public" / "hard.png"
    os.link(private_src, hard_target)

    # 4. FIFO special file inside public_paths
    fifo_path = repo / "assets" / "public" / "pipe.png"
    os.mkfifo(fifo_path)

    policy = dlp_policy.PathPolicy(public_paths=("assets/public/**", "assets/linkdir/**"))

    for hostile in (
        "assets/public/escape.png",
        "assets/linkdir/secret.txt",
        "assets/public/hard.png",
        "assets/public/pipe.png",
        "assets/public/.\uff45\uff4e\uff56",
        "../outside/secret.txt",
        "/etc/passwd",
        "assets/public/../../outside/secret.txt",
    ):
        res = dlp_policy.classify_path("private", policy, hostile, repo_root=repo)
        assert res.data_class == "sensitive" and res.confined is False, hostile


def test_classify_paths_fails_closed_over_target_cap() -> None:
    policy = dlp_policy.PathPolicy()
    many = [f"src/file_{i}.py" for i in range(dlp_policy.MAX_TARGET_PATHS + 1)]
    res = dlp_policy.classify_paths("public", policy, many)
    assert res.data_class == "sensitive" and res.confined is False


@pytest.mark.parametrize("bad_input", ["ops/secret.md", "", b"ops/secret.md", bytearray(b"secret")])
def test_classify_paths_rejects_bare_string_or_bytes(bad_input: Any) -> None:
    """F4 regression: bare str/bytes must fail closed instead of iterating single characters."""
    policy = dlp_policy.PathPolicy(private_paths=("ops/**",))
    res = dlp_policy.classify_paths("public", policy, bad_input)
    assert res.data_class == "sensitive" and res.confined is False and res.matched_rule == "invalid-target-paths"


# -- Prompt one-way downgrade parser -------------------------------------------------------------


def test_prompt_downgrade_is_strictly_one_way() -> None:
    assert dlp_policy.prompt_downgrade_class("data-class: public\nDo work") is None
    assert dlp_policy.prompt_downgrade_class("data_class: internal\nDo work") is None
    assert dlp_policy.prompt_downgrade_class("data-class: private\nDo work") == "private"
    assert dlp_policy.prompt_downgrade_class("sensitivity: sensitive\nDo work") == "sensitive"
    # Strictest wins even when a later header tries to upgrade back to public
    assert (
        dlp_policy.prompt_downgrade_class("data-class: private\nclassification: sensitive\ndata-class: public")
        == "sensitive"
    )


# -- Hardware-agnostic 6-state classifier --------------------------------------------------------


def test_classifier_six_states_and_on_unavailable_policies() -> None:
    # 1. disabled
    disabled = dlp_policy.evaluate_classifier(dlp_policy.ClassifierConfig(enabled=False))
    assert disabled.state == "disabled" and disabled.action == "deterministic" and disabled.audit_note == ""

    # 2. unconfigured
    unconf = dlp_policy.evaluate_classifier(
        dlp_policy.ClassifierConfig(enabled=True, endpoints=(), on_unavailable="degrade_to_deterministic")
    )
    assert unconf.state == "unconfigured" and unconf.action == "deterministic" and "degraded" in unconf.audit_note

    # 3. ready
    cfg = dlp_policy.ClassifierConfig(enabled=True, endpoints=("ep-a", "ep-b"), on_unavailable="fail_closed")
    probes_map = {
        "ep-a": Probe("ep-a", "http://127.0.0.1:11434", False),
        "ep-b": Probe("ep-b", "http://127.0.0.1:11435", True),
    }
    ready = dlp_policy.evaluate_classifier(cfg, probes_map)
    assert ready.state == "ready" and ready.action == "ready"

    # 4. busy + fail_closed
    busy = dlp_policy.evaluate_classifier(
        cfg, {"ep-a": Probe("ep-a", "http://127.0.0.1:11434", False, error="busy (exit 75)")}
    )
    assert busy.state == "busy" and busy.action == "deny"

    # 5. unavailable + prompt_owner
    cfg_prompt = dlp_policy.ClassifierConfig(enabled=True, endpoints=("ep-a",), on_unavailable="prompt_owner")
    unavail = dlp_policy.evaluate_classifier(cfg_prompt, {"ep-a": Probe("ep-a", "http://127.0.0.1:11434", False)})
    assert unavail.state == "unavailable" and unavail.action == "prompt_owner"

    # 6. unknown (probes is None or endpoint missing from probes)
    unknown = dlp_policy.evaluate_classifier(cfg_prompt, None)
    assert unknown.state == "unknown" and unknown.action == "prompt_owner"
    unknown_missing = dlp_policy.evaluate_classifier(cfg_prompt, {})
    assert unknown_missing.state == "unknown"


def test_classifier_schema_validates_endpoints_against_agents_yaml() -> None:
    d = _doc()
    d["dlp"] = {
        "classifier": {
            "enabled": True,
            "endpoints": ["instance-a"],
            "on_unavailable": "fail_closed",
        }
    }
    parsed = parse_agents(d)
    assert parsed.dlp.classifier.enabled is True
    assert parsed.dlp.classifier.endpoints == ("instance-a",)

    d_bad = _doc()
    d_bad["dlp"] = {"classifier": {"enabled": True, "endpoints": ["nonexistent-ep"]}}
    with pytest.raises(ConfigError, match=r"dlp\.classifier\.endpoints\[0\].*not a configured ollama endpoint"):
        parse_agents(d_bad)

    d_bad_bool = _doc()
    d_bad_bool["dlp"] = {"classifier": {"enabled": "yes"}}
    with pytest.raises(ConfigError, match=r"dlp\.classifier\.enabled"):
        parse_agents(d_bad_bool)


# -- Public-repo data_class drift check & safo doctor integration --------------------------------


def test_data_class_drift_detects_unlisted_missing_and_mismatched_repos() -> None:
    d = _doc()
    d["hooks"] = {**d.get("hooks", {}), "tracking_repos": ["acme/pub-unlisted", "acme/no-class", "acme/clean"]}
    d["repos"] = {
        "acme/no-class": {"stage": "development"},  # omits explicit data_class
        "acme/clean": {"stage": "production", "data_class": "public"},
        "acme/wrong": {"stage": "production", "data_class": "private"},
    }
    doc = parse_agents(d)
    findings = dlp_policy.check_data_class_drift(
        doc,
        expected_classes={
            "acme/pub-unlisted": "public",
            "acme/no-class": "public",
            "acme/clean": "public",
            "acme/wrong": "public",
            "acme/missing-expected": "public",
        },
    )
    by_repo = {(f.repo, f.kind): f for f in findings}
    assert ("acme/pub-unlisted", "unlisted-tracking-repo") in by_repo
    assert ("acme/no-class", "missing-data-class") in by_repo
    assert ("acme/wrong", "classification-mismatch") in by_repo
    assert ("acme/missing-expected", "missing-repo") in by_repo
    assert not any(f.repo == "acme/clean" for f in findings)


def test_data_class_drift_rejects_invalid_expected_classes() -> None:
    doc = parse_agents(_doc())
    with pytest.raises(ConfigError, match="invalid repository slug"):
        dlp_policy.check_data_class_drift(doc, expected_classes={"not-a-slug": "public"})
    with pytest.raises(ConfigError, match="is not one of"):
        dlp_policy.check_data_class_drift(doc, expected_classes={"acme/app": "secret"})
    with pytest.raises(ConfigError, match="duplicate repository"):
        dlp_policy.check_data_class_drift(doc, expected_classes={"Acme/App": "public", "acme/app": "public"})


def test_doctor_reports_data_class_drift_offline_and_supports_strict_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from test_doctor import stock

    bindir = tmp_path / "bin"
    home = tmp_path / "home"
    bindir.mkdir()
    home.mkdir()
    stock(bindir)

    from safo import prereqs

    trusted_directory = prereqs._trusted_directory
    monkeypatch.setattr(prereqs, "_trusted_directory", lambda path: path in tmp_path.parents or trusted_directory(path))
    monkeypatch.chdir(home)

    d = _doc()
    d["hooks"] = {**d.get("hooks", {}), "tracking_repos": ["acme/untracked-pub"]}
    d["repos"] = {"acme/omitted": {"stage": "development"}}
    agents_file = home / ".config" / "safo" / "agents.yaml"
    agents_file.parent.mkdir(parents=True)
    agents_file.write_text(yaml.safe_dump(d), encoding="utf-8")
    agents_file.chmod(0o600)
    lessons = agents_file.parent / "docs" / "lessons.md"
    lessons.parent.mkdir(exist_ok=True)
    lessons.write_bytes((ROOT / "docs" / "lessons.md").read_bytes())

    # Default doctor warns but exits 0
    out, err = io.StringIO(), io.StringIO()
    code = main(["doctor"], env={"PATH": str(bindir), "HOME": str(home)}, out=out, err=err)
    assert code == 0 and err.getvalue() == ""
    assert "WARN: data_class drift: acme/omitted:" in out.getvalue()
    assert "WARN: data_class drift: acme/untracked-pub:" in out.getvalue()

    # --strict-data-class exits 1 (EXIT_DRIFT)
    out2, err2 = io.StringIO(), io.StringIO()
    code2 = main(["doctor", "--strict-data-class"], env={"PATH": str(bindir), "HOME": str(home)}, out=out2, err=err2)
    assert code2 == 1 and "FAIL: data_class drift:" in out2.getvalue()

    # Clean config prints OK and exits 0 even under --strict-data-class
    d["repos"] = {
        "acme/untracked-pub": {"stage": "production", "data_class": "public"},
        "acme/omitted": {"stage": "development", "data_class": "private"},
    }
    agents_file.write_text(yaml.safe_dump(d), encoding="utf-8")
    out3, err3 = io.StringIO(), io.StringIO()
    code3 = main(["doctor", "--strict-data-class"], env={"PATH": str(bindir), "HOME": str(home)}, out=out3, err=err3)
    assert code3 == 0 and "DLP data_class drift: OK" in out3.getvalue()

    # --expect-data-class detects classification mismatch offline and fails closed on invalid syntax
    out_exp, err_exp = io.StringIO(), io.StringIO()
    code_exp = main(
        ["doctor", "--strict-data-class", "--expect-data-class", "acme/omitted=public"],
        env={"PATH": str(bindir), "HOME": str(home)},
        out=out_exp,
        err=err_exp,
    )
    assert code_exp == 1 and "configured as data_class=private but expected public" in out_exp.getvalue()

    out_bad_exp, err_bad_exp = io.StringIO(), io.StringIO()
    code_bad_exp = main(
        ["doctor", "--expect-data-class", "not-valid-syntax"],
        env={"PATH": str(bindir), "HOME": str(home)},
        out=out_bad_exp,
        err=err_bad_exp,
    )
    assert code_bad_exp == 1 and "invalid --expect-data-class" in out_bad_exp.getvalue()

    # F5 regression: missing or malformed agents.yaml under --strict-data-class or explicit --agents MUST fail closed
    missing_path = str(home / "no-such-agents.yaml")
    out4, err4 = io.StringIO(), io.StringIO()
    code4 = main(
        ["doctor", "--strict-data-class", "--agents", missing_path],
        env={"PATH": str(bindir), "HOME": str(home)},
        out=out4,
        err=err4,
    )
    assert code4 == 1 and "FAIL: data_class drift: agents configuration could not be loaded" in out4.getvalue()
    assert missing_path not in out4.getvalue()

    broken_file = home / "broken-agents.yaml"
    broken_file.write_text("version: [unclosed\n", encoding="utf-8")
    broken_file.chmod(0o600)
    out5, err5 = io.StringIO(), io.StringIO()
    code5 = main(
        ["doctor", "--agents", str(broken_file)],
        env={"PATH": str(bindir), "HOME": str(home)},
        out=out5,
        err=err5,
    )
    assert code5 == 1 and "FAIL: data_class drift: agents configuration could not be loaded" in out5.getvalue()
    assert str(broken_file) not in out5.getvalue()

    agents_file.unlink()
    out6, err6 = io.StringIO(), io.StringIO()
    code6 = main(["doctor", "--strict-data-class"], env={"PATH": str(bindir), "HOME": str(home)}, out=out6, err=err6)
    assert code6 == 1 and "FAIL: data_class drift: agents configuration could not be loaded" in out6.getvalue()

    # Combining --hooks-e2e with data_class/agents flags fails closed with ConfigError (exit 2)
    for combo in (
        ["doctor", "--hooks-e2e", "--strict-data-class"],
        ["doctor", "--hooks-e2e", "--expect-data-class", "acme/omitted=public"],
        ["doctor", "--hooks-e2e", "--agents", str(agents_file)],
        ["doctor", "--hooks-e2e", "--agents-local", str(agents_file)],
    ):
        out_c, err_c = io.StringIO(), io.StringIO()
        code_c = main(combo, env={"PATH": str(bindir), "HOME": str(home)}, out=out_c, err=err_c)
        assert code_c == 2 and "cannot be combined with --hooks-e2e" in err_c.getvalue(), combo
    assert doctor_mode is not None


def test_dispatchcheck_forwards_target_paths_for_axis3(tmp_path: Path) -> None:
    import argparse
    import datetime as dt

    from safo.context import LocalContext

    repo = tmp_path / "repo"
    (repo / "ops").mkdir(parents=True)
    (repo / "ops" / "secret.md").write_text("private", encoding="utf-8")
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "app.py").write_text("print('ok')\n", encoding="utf-8")

    d = _doc()
    d["hooks"] = {
        **d.get("hooks", {}),
        "tracking_repos": ["owner/repo"],
        "tracking_exempt_repos": ["owner/repo"],
    }
    d["repos"] = {
        "owner/repo": {
            "stage": "development",
            "data_class": "public",
            "private_paths": ["ops/**"],
        }
    }
    agents_file = tmp_path / "agents.yaml"
    agents_file.write_text(yaml.safe_dump(d), encoding="utf-8")
    agents_file.chmod(0o600)
    lessons = tmp_path / "docs" / "lessons.md"
    lessons.parent.mkdir(exist_ok=True)
    lessons.write_bytes((ROOT / "docs" / "lessons.md").read_bytes())

    ctx = LocalContext(io.StringIO(), {"HOME": str(tmp_path)}, dt.datetime.now(dt.UTC), issue_lookup=lambda _: "open")
    args = argparse.Namespace(agents=str(agents_file), agents_local="")
    brief = "issue: owner/repo#7\nlocal-llm: n/a - code implementation\nresearch: n/a - repo only\nDo work.\n"

    # F2 regression: private_paths enforced when repo is supplied to dispatchcheck
    priv_denied = dispatchcheck.check_brief(
        ctx,
        args,
        "codex",
        "gpt-6-sol",
        brief,
        data_class="public",
        target_paths=["ops/secret.md"],
        repo_root=repo,
        repo="owner/repo",
    )
    assert priv_denied.allowed is False
    assert any("private_paths" in r for r in priv_denied.reasons)

    # F2 regression: omitting repo when agents.yaml defines path overrides fails closed
    unbound_denied = dispatchcheck.check_brief(
        ctx,
        args,
        "codex",
        "gpt-6-sol",
        brief,
        data_class="public",
        target_paths=["ops/secret.md"],
        repo_root=repo,
    )
    assert unbound_denied.allowed is False
    assert any("bound or named repository" in r for r in unbound_denied.reasons)

    # F2 regression: passing repo= for path policy NEVER grants tracking_exempt_repos to CLI launches
    no_issue_brief = "local-llm: n/a - code implementation\nresearch: n/a - repo only\nDo work.\n"
    no_issue = dispatchcheck.check_brief(
        ctx,
        args,
        "codex",
        "gpt-6-sol",
        no_issue_brief,
        data_class="public",
        target_paths=["src/app.py"],
        repo_root=repo,
        repo="owner/repo",
    )
    assert no_issue.allowed is False
    assert any("issue" in r.lower() for r in no_issue.reasons)

    # Unconfined path in dispatchcheck fails closed
    bad = dispatchcheck.check_brief(
        ctx,
        args,
        "codex",
        "gpt-6-sol",
        brief,
        data_class="public",
        target_paths=["../escape.py"],
        repo_root=repo,
        repo="owner/repo",
    )
    assert bad.allowed is False
    assert any("confinement" in r for r in bad.reasons)

    # Confined normal path with named repo allowed
    good = dispatchcheck.check_brief(
        ctx,
        args,
        "codex",
        "gpt-6-sol",
        brief,
        data_class="public",
        target_paths=["src/app.py"],
        repo_root=repo,
        repo="owner/repo",
    )
    assert good.allowed is True


def test_apply_rule_strictness_never_weakens_immutable_or_skip_rules() -> None:
    d = _doc()
    d["dlp"] = {
        "rule_strictness": {
            "public": {
                "research-route": "off",
                "no-local-step": "warn",
                "pace-route": "off",
                "no-issue": "block",
            }
        }
    }
    policy = parse_agents(d).dlp
    rules = ["local-only", "research-route", "no-local-step", "pace-route", "no-issue"]
    reasons = ["r1", "r2", "r3", "r4", "r5"]
    kept_r, kept_m, block_r, warn_r = dlp_policy.apply_rule_strictness(
        policy, "public", rules, reasons, skip_rules=frozenset({"pace-route"})
    )
    assert kept_r == ["local-only", "no-local-step", "pace-route", "no-issue"]
    assert kept_m == ["r1", "r3", "r4", "r5"]
    assert block_r == ("no-issue",)
    assert warn_r == ("no-local-step",)

    # Length mismatch fails closed (drops nothing)
    same_r, same_m, b2, w2 = dlp_policy.apply_rule_strictness(policy, "public", ["research-route"], [])
    assert same_r == ["research-route"] and same_m == [] and b2 == () and w2 == ()


def test_dlp_module_docs_and_tests_contain_no_em_dashes() -> None:
    em_dash = chr(8212)
    for rel in (
        "src/safo/dlp_policy.py",
        "src/safo/agentsfile.py",
        "src/safo/hooks.py",
        "src/safo/dispatchcheck.py",
        "src/safo/modes/dispatch_check.py",
        "src/safo/routing.py",
        "src/safo/modes/doctor.py",
        "docs/hooks.md",
        "docs/prerequisites.md",
        "agents.yaml",
        "tests/test_dlp_policy.py",
        "tests/test_hooks_dlp.py",
    ):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert em_dash not in text, f"em dash found in {rel}"
