# SPDX-License-Identifier: Apache-2.0
"""doctor: is each prerequisite present, missing or too old? Read-only; see docs/prerequisites.md.

Exit 0 when every REQUIRED prerequisite is present (python, git, gh at their minimums); 1 otherwise. Optional tools,
plugins and skill packs are reported and never change the code. The only thing run is `<tool> --version`; no value of
the environment is printed or passed on.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from safo import hooks_e2e, prereqs, routing_health, routing_selftest
from safo.context import LocalContext
from safo.errors import EXIT_DRIFT, EXIT_OK, ConfigError
from safo.localfiles import load_agents_for
from safo.modes import LOCAL, LocalMode, register_local
from safo.prereqs import Result


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = __doc__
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


def describe(r: Result) -> str:
    level = "required" if r.required else "optional"
    have = prereqs.dotted(r.version)
    need = f">= {prereqs.dotted(r.minimum)}" if r.minimum else ""
    detail = " ".join(x for x in (have, need, level, r.note) if x)
    return f"{r.status:<10} {r.name:<28} {detail}"


def local_configured(ctx: LocalContext) -> bool:
    """Check the same trusted files as local run without contacting any endpoint."""
    if "local" not in LOCAL:
        return False
    try:
        doc = load_agents_for(ctx, argparse.Namespace(agents="", agents_local=""))
        return any(
            doc.agent(agent).kind == "ollama"
            for shape in doc.shapes
            if shape.local_role != "embedding"
            for agent in shape.chain
        )
    except (ConfigError, OSError, ValueError):
        return False


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    if getattr(args, "hooks_e2e", False):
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
        ctx.say("Hint: SAFO config unavailable in this sandbox. Verify Claude and Codex on the host.")
    for tool in prereqs.TOOLS:
        result = prereqs.check_tool(tool, ctx.env, ctx.run)
        if tool.name == "llm-local" and result.status == "missing" and local_configured(ctx):
            result = Result("safo local", "present", False, note="configured, endpoint not probed")
        if limited and tool.name in ("claude", "codex") and result.status in ("missing", "too old"):
            result = Result(tool.name, "unreadable", tool.required, result.version, tool.minimum, "host unverified")
        results.append(result)
    results += prereqs.check_extras(home)
    for r in results:
        ctx.say(describe(r))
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
    failing = [r.name for r in results if r.failing]
    if failing:
        ctx.say(f"FAIL: required and not satisfied: {', '.join(failing)}. See docs/prerequisites.md")
    if failing or not routing_ok or routing_failures:
        return EXIT_DRIFT
    ctx.say("OK: every required prerequisite is present")
    return EXIT_OK


register_local(
    LocalMode("doctor", "Check that each prerequisite is present and new enough (read-only)", add_arguments, run)
)
