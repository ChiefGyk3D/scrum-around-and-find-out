# SPDX-License-Identifier: Apache-2.0
"""doctor: is each prerequisite present, missing or too old? Read-only; see docs/prerequisites.md.

Exit 0 when every REQUIRED prerequisite is present (python, git, gh at their minimums); 1 otherwise. Optional tools,
plugins and skill packs are reported and never change the code. The only thing run is `<tool> --version`; no value of
the environment is printed or passed on.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping
from pathlib import Path

from safo import dlp_policy, doctor_preflight, hooks_e2e, prereqs, routing_health, routing_selftest
from safo.agentsfile import AgentsFile
from safo.context import LocalContext
from safo.errors import EXIT_DRIFT, EXIT_OK, ConfigError
from safo.localfiles import add_agents_arguments, load_agents_for
from safo.modes import LOCAL, LocalMode, register_local
from safo.prereqs import Result


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = __doc__
    add_agents_arguments(parser)
    parser.add_argument(
        "--hooks-e2e",
        action="store_true",
        help="run live end-to-end self-test of installed hook binaries in an isolated temporary directory",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit JSON output (requires --hooks-e2e)",
    )
    parser.add_argument(
        "--command-dir",
        default=None,
        help="explicit trusted directory holding installed SAFO hook binaries (requires --hooks-e2e)",
    )
    parser.add_argument(
        "--tools-dir",
        default=None,
        help="explicit trusted directory holding optional external parity hook binaries (requires --hooks-e2e)",
    )
    parser.add_argument(
        "--strict-data-class",
        action="store_true",
        help="fail (exit 1) when agents.yaml has data_class drift on configured or tracked repos",
    )
    parser.add_argument(
        "--expect-data-class",
        action="append",
        default=[],
        metavar="OWNER/REPO=CLASS",
        help="assert expected data_class for a repo offline (repeatable, e.g. owner/repo=public)",
    )


def describe(r: Result) -> str:
    level = "required" if r.required else "optional"
    have = prereqs.dotted(r.version)
    need = f">= {prereqs.dotted(r.minimum)}" if r.minimum else ""
    detail = " ".join(x for x in (have, need, level, r.note) if x)
    return f"{r.status:<10} {r.name:<28} {detail}"


def _parse_expected_classes(items: list[str]) -> tuple[dict[str, str] | None, bool]:
    """Parse repeatable `OWNER/REPO=CLASS` CLI entries offline; returns (mapping, invalid)."""
    if not items:
        return None, False
    out: dict[str, str] = {}
    seen: set[str] = set()
    for raw in items:
        if type(raw) is not str or "=" not in raw:
            return None, True
        repo_name, _, cls_name = raw.partition("=")
        repo_name = repo_name.strip()
        cls_name = cls_name.strip()
        key = repo_name.lower()
        if not repo_name or cls_name not in dlp_policy.DATA_CLASSES or key in seen:
            return None, True
        seen.add(key)
        out[repo_name] = cls_name
    return out, False


def _load_agents_safe(ctx: LocalContext, args: argparse.Namespace) -> tuple[AgentsFile | None, bool]:
    """Read trusted agents config offline without contacting any endpoint or leaking errors.

    Returns (doc, load_failed).
    """
    normalized = argparse.Namespace(
        agents=getattr(args, "agents", "") or "",
        agents_local=getattr(args, "agents_local", "") or "",
    )
    has_explicit = bool(
        normalized.agents
        or normalized.agents_local
        or ctx.env.get("SAFO_AGENTS", "")
        or ctx.env.get("SAFO_AGENTS_LOCAL", "")
    )
    if not has_explicit and not ctx.env.get("HOME", ""):
        return None, True
    try:
        return load_agents_for(ctx, normalized), False
    except (ConfigError, OSError, ValueError):
        return None, True


def heavy_mode_report(env: Mapping[str, str], *, limited: bool = False) -> tuple[list[str], bool]:
    """The heavy-work offload line for `safo doctor` (#1356) and whether it passes. A machine configured for local heavy
    work is reported as such, never as a runner outage; a heavy.yaml or SAFO_HEAVY_MODE that cannot be trusted fails
    visibly (it is never read as `local`). Nothing is probed or contacted."""
    from safo import heavy

    try:
        found = heavy.machine_offload(env)
    except Exception:
        return ["FAIL: heavy-work mode: the check itself failed to run"], False
    if found.invalid:
        if limited and found.unreadable:  # only a permission-denied lookup inside a sandbox may stay unverified
            return [f"Heavy-work offload: unverified in this sandbox ({found.detail})"], True
        return [f"FAIL: heavy-work config: {found.detail} (local mode is not applied)"], False
    if found.local:
        note = (
            " safo-suite itself still needs heavy.yaml (enabled: false) or --local to run here."
            if found.source == heavy.MODE_SOURCE_ENV
            else ""
        )
        return [
            f"Heavy-work offload: local mode ({found.source}); runner not probed, no outage alarm. "
            f"data_class rules are unchanged.{note}"
        ], True
    return [
        f"Heavy-work offload: remote mode ({found.source}); `safo hooks status` shows the runner probe. "
        "Set `heavy_work.enabled: false` in heavy.yaml for a local-only machine."
    ], True


def local_configured(ctx: LocalContext, doc: AgentsFile | None = None) -> bool:
    """Check the same trusted files as local run without contacting any endpoint."""
    if "local" not in LOCAL:
        return False
    loaded = doc if doc is not None else _load_agents_safe(ctx, argparse.Namespace(agents="", agents_local=""))[0]
    if loaded is None:
        return False
    return any(
        loaded.agent(agent).kind == "ollama"
        for shape in loaded.shapes
        if shape.local_role != "embedding"
        for agent in shape.chain
    )


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    if getattr(args, "hooks_e2e", False):
        if (
            getattr(args, "strict_data_class", False)
            or bool(getattr(args, "expect_data_class", ()) or ())
            or bool(getattr(args, "agents", "") or "")
            or bool(getattr(args, "agents_local", "") or "")
        ):
            raise ConfigError(
                "--strict-data-class, --expect-data-class, --agents, and --agents-local "
                "cannot be combined with --hooks-e2e"
            )
        report = hooks_e2e.run_e2e(
            ctx.env,
            command_dir=getattr(args, "command_dir", None),
            tools_dir=getattr(args, "tools_dir", None),
        )
        if getattr(args, "json", False):
            for ln in hooks_e2e.format_json(report).splitlines():
                ctx.say(ln)
        else:
            for ln in hooks_e2e.format_text(report):
                ctx.say(ln)
        return EXIT_OK if report.ok else EXIT_DRIFT
    if (
        getattr(args, "json", False)
        or getattr(args, "command_dir", None) is not None
        or getattr(args, "tools_dir", None) is not None
    ):
        raise ConfigError("--json, --command-dir, and --tools-dir require --hooks-e2e")
    home_value = ctx.env.get("HOME", "")
    home = Path(home_value) if home_value else None
    results = [prereqs.check_python()]
    limited = prereqs.sandbox_hides_config(ctx.env)
    if limited:
        ctx.say("Hint: SAFO config unavailable in this sandbox. Verify Antigravity, Codex, and Claude on the host.")
    agents_doc, agents_failed = _load_agents_safe(ctx, args)
    explicit_agents = bool(getattr(args, "agents", "") or getattr(args, "agents_local", ""))
    strict_flag = bool(getattr(args, "strict_data_class", False))
    for tool in prereqs.TOOLS:
        result = prereqs.check_tool(tool, ctx.env, ctx.run)
        if tool.name == "llm-local" and result.status == "missing" and local_configured(ctx, agents_doc):
            result = Result("safo local", "present", False, note="configured, endpoint not probed")
        if limited and tool.name in ("claude", "codex") and result.status in ("missing", "too old"):
            result = Result(tool.name, "unreadable", tool.required, result.version, tool.minimum, "host unverified")
        results.append(result)
    results += prereqs.check_extras(home)
    for r in results:
        ctx.say(describe(r))
    for line in doctor_preflight.report(ctx.env):
        ctx.say(line)
    try:
        routing_ok, routing_line = routing_health.current_routing_status()
    except Exception:
        routing_ok, routing_line = False, "ROUTING FAIL: the routing check itself failed to run"
    ctx.say(routing_line)
    if not routing_ok:
        ctx.say(f"FAIL: routing: {routing_line}")
    try:
        routing_failures = routing_selftest.run_selftest()
    except Exception:
        routing_failures = ["selftest: could not run"]
    for failure in routing_failures:
        ctx.say(f"FAIL: routing selftest: {failure}")
    if not routing_failures:
        ctx.say("Routing selftest: PASS")
    heavy_lines, heavy_ok = heavy_mode_report(ctx.env, limited=limited)
    for heavy_line in heavy_lines:
        ctx.say(heavy_line)
    drift_findings: tuple[dlp_policy.DriftFinding, ...] = ()
    raw_expected = list(getattr(args, "expect_data_class", ()) or ())
    expected_classes, expected_invalid = _parse_expected_classes(raw_expected)
    agents_config_error = agents_failed and (strict_flag or explicit_agents or bool(raw_expected))
    if expected_invalid:
        ctx.say("FAIL: data_class drift: invalid --expect-data-class specification (expected OWNER/REPO=CLASS)")
    elif agents_config_error:
        ctx.say("FAIL: data_class drift: agents configuration could not be loaded (missing or invalid)")
    elif agents_doc is not None and (agents_doc.repos or agents_doc.hooks.tracking_repos or expected_classes):
        try:
            drift_findings = dlp_policy.check_data_class_drift(agents_doc, expected_classes=expected_classes)
        except ConfigError:
            expected_invalid = True
            ctx.say("FAIL: data_class drift: invalid --expect-data-class specification (expected OWNER/REPO=CLASS)")
        else:
            if drift_findings:
                for line in dlp_policy.format_drift_findings(drift_findings):
                    ctx.say(line)
            else:
                ctx.say("DLP data_class drift: OK")
    strict_drift = strict_flag and bool(drift_findings)
    if strict_drift:
        ctx.say(f"FAIL: data_class drift: {len(drift_findings)} repository classification issue(s) found")
    failing = [r.name for r in results if r.failing]
    if failing:
        ctx.say(f"FAIL: required and not satisfied: {', '.join(failing)}. See docs/prerequisites.md")
    if failing or not routing_ok or routing_failures or strict_drift or agents_config_error or expected_invalid:
        return EXIT_DRIFT
    if not heavy_ok:
        return EXIT_DRIFT
    ctx.say("OK: every required prerequisite is present")
    return EXIT_OK


register_local(
    LocalMode("doctor", "Check that each prerequisite is present and new enough (read-only)", add_arguments, run)
)
