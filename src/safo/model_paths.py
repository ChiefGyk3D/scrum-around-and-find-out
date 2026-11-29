# SPDX-License-Identifier: Apache-2.0
"""Code-built inventory of paths that can carry untrusted text to a model."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

SAFE_PRIVILEGES = ("no tools", "no write", "no secrets")


class DecisionPoint(StrEnum):
    NONE_DISPLAY_ONLY = "NONE_DISPLAY_ONLY"
    CODE_RULE = "CODE_RULE"
    HUMAN = "HUMAN"


@dataclass(frozen=True)
class ModelPath:
    id: str
    module: str
    function: str
    trigger: str
    untrusted_inputs: str
    model: str
    output_use: str
    privileges: tuple[str, str, str]
    network: str
    guard: str
    status: str = "CLOSED"
    open_reason: str = ""
    decision_point: DecisionPoint = DecisionPoint.NONE_DISPLAY_ONLY
    decision_function: str = ""
    output_reaches_effect: bool = False


MODEL_PATHS = (
    ModelPath(
        "draft-github",
        "safo.localdraft",
        "_draft",
        "safo-draft issue, pr, or comment",
        "operator request and facts file or standard input",
        "local llm-local model selected by argument or fixed draft default",
        "checked, shown for confirmation unless --yes, then written to GitHub",
        SAFE_PRIVILEGES,
        "the local model endpoint only",
        "byte caps, fail-closed unsafe-output checks, deny list, --body-file stdin, fixed argv, confirmation, "
        "data block with per-call canary (a hit refuses), counts-only events log",
        "OPEN",
        "S6 must put instructions after untrusted text",
        DecisionPoint.HUMAN,
        output_reaches_effect=True,
    ),
    ModelPath(
        "draft-digest",
        "safo.localdraft",
        "_digest",
        "safo-draft digest",
        "CI log or board drift text read from a file or standard input",
        "fixed local digest model through llm-local",
        "displayed only",
        SAFE_PRIVILEGES,
        "the local model endpoint only",
        "code groups and caps input; data block with per-call canary (a hit withholds the summary); "
        "counts-only events log; output never parsed or acted on",
        "OPEN",
        "epic #657 follow-up S6 must put instructions after untrusted text and prove truncation behavior",
    ),
    ModelPath(
        "local-evaluation",
        "safo.localeval",
        "run_one",
        "safo-eval and safo-eval-canary",
        "versioned evaluation cases, including hostile issue and log fixtures",
        "explicit local model through llm-local",
        "stored as evaluation data; the canary maps validated scores to an alert state through dropped",
        SAFE_PRIVILEGES,
        "the local model endpoint only",
        "fixed argv, closed stdin, timeout, size caps, and result schema checks",
        "OPEN",
        "epic #657 follow-up S5 owns strict llm-local --json envelope parsing",
        DecisionPoint.CODE_RULE,
        "safo.evalcanary.dropped",
        True,
    ),
    ModelPath(
        "truncation-canary",
        "safo.evalcanary",
        "_default_probe_runner.call",
        "safo-eval-canary",
        "synthetic canary prompt generated in code",
        "explicit local model through llm-local",
        "validated probe state is mapped to an alert exit through probe_decision",
        SAFE_PRIVILEGES,
        "the local model endpoint only",
        "fixed argv, closed stdin, bounded wait, synthetic input, and enumerated result states",
        decision_point=DecisionPoint.CODE_RULE,
        decision_function="safo.evalcanary.probe_decision",
        output_reaches_effect=True,
    ),
    ModelPath(
        "local-run",
        "safo.modes.local",
        "run",
        "safo local run",
        "operator-named prompt file, which may contain third-party text",
        "first fitting local Ollama model from the configured routing chain",
        "displayed and logged as a draft outcome only",
        SAFE_PRIVILEGES,
        "the configured local model endpoint only",
        "bounded file read, checked routing, pinned endpoint, timeout, and draft-only label",
    ),
    ModelPath(
        "status-headline",
        "safo.headline",
        "local_headline",
        "safo status --post",
        "code-computed card counts only; no issue titles or prose",
        "local Ollama model from the status-headline routing shape",
        "closed-list sentence appended to code-rendered status prose",
        SAFE_PRIVILEGES,
        "the configured local model endpoint only",
        "counts-only prompt and full-response closed-list validation",
        "OPEN",
        "epic #657 follow-up S5 owns the headline closed-list path and its proof",
        DecisionPoint.CODE_RULE,
        "safo.headline.headline_decision",
        True,
    ),
    ModelPath(
        "ollama-generate-transport",
        "safo.ollama",
        "generate",
        "called by local-run and status-headline",
        "prompt supplied by the registered caller",
        "caller-selected local Ollama model at a checked endpoint",
        "returned to the registered caller",
        SAFE_PRIVILEGES,
        "one pinned model endpoint; proxies and redirects are disabled",
        "native generate request has no tools, fixed options, bounded reply, and endpoint pinning",
    ),
    ModelPath(
        "gemini-free",
        "safo.gemini",
        "_post",
        "safo gemini ask",
        "operator prompt explicitly declared public",
        "allow-listed free remote model selected by argument",
        "displayed and metered only",
        SAFE_PRIVILEGES,
        "one pinned vendor request without redirects or retries",
        "public-material declaration, secret-shape and private-term scans, quotas, caps, and fixed no-tool request",
    ),
    ModelPath(
        "gemini-broker",
        "safo.broker.pipeline",
        "Pipeline.call",
        "approved broker client request",
        "signed public prompt supplied by the broker client",
        "allow-listed paid remote model bound into the approval",
        "text is returned to the client; images use the separate safe writer",
        SAFE_PRIVILEGES,
        "one pinned vendor request without redirects or retries",
        "signed prompt binding, spend gate, fixed no-tool template, caps, ledger, and strict reply parser",
    ),
    ModelPath(
        "gemini-broker-request",
        "safo.broker.vendor",
        "build_request",
        "called by the approved broker pipeline",
        "canonical signed public broker prompt",
        "approval-bound paid remote model",
        "request is sent only by the broker pipeline",
        SAFE_PRIVILEGES,
        "no network in this function; the pipeline owns the one pinned request",
        "fixed request templates contain no tools, search, cached content, or input files",
    ),
    *(
        ModelPath(
            f"codex-{kind}",
            "safo.codexrun",
            "execute",
            f"safo-codex-run --class {kind}",
            "owner-only prompt file that may quote third-party code, issues, logs, or model output",
            "fixed remote Codex model and tier for the class",
            "final response is stored in a private result file for a person or lead to review",
            privileges,
            network,
            guard,
            "OPEN",
            reason,
            DecisionPoint.HUMAN,
            output_reaches_effect=True,
        )
        for kind, privileges, network, guard, reason in (
            (
                "implementer",
                ("Codex tools", "workspace write", "Codex authentication state"),
                "model service network; sandbox network is configured off for tools",
                "owner-only bounded prompt, secret scan, allow-list environment, policy-checked sandbox and timeout",
                "tools and write access by design; sandbox mode and offline sandbox network are policy-enforced "
                "(docs/agent-sandbox-policy.md), but authentication state is readable, the data block is not "
                "enforced, and the lead-only external write is doctrine",
            ),
            (
                "review",
                ("Codex read tools", "no write", "Codex authentication state"),
                "model service network",
                "owner-only bounded prompt, secret scan, allow-list environment, fixed read-only sandbox and timeout",
                "read-only sandbox is policy-enforced (docs/agent-sandbox-policy.md); authentication state stays "
                "readable and the data block and lead-only external write are not code-enforced",
            ),
            (
                "copy",
                ("Codex read tools", "no write", "Codex authentication state"),
                "model service network",
                "owner-only bounded prompt, secret scan, bwrap read confinement, fixed read-only sandbox and timeout",
                "read-only sandbox is policy-enforced (docs/agent-sandbox-policy.md); authentication state stays "
                "readable and the data block and lead-only external write are not code-enforced",
            ),
            (
                "security",
                ("Codex read tools", "no write", "Codex authentication state"),
                "model service network",
                "owner-only bounded prompt, secret scan, bwrap read confinement, fixed cyber tier and timeout",
                "read-only sandbox is policy-enforced (docs/agent-sandbox-policy.md); authentication state stays "
                "readable and the data block and lead-only external write are not code-enforced",
            ),
        )
    ),
)


def _cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ")


def render_model_paths_table(paths: tuple[ModelPath, ...] = MODEL_PATHS) -> str:
    """Render the committed Markdown inventory from the code-built registry."""
    lines = [
        "| ID | Module and function | Trigger | Untrusted input | Model | Output use | Privileges | Network | Guard "
        "| Decision point | State |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for path in paths:
        state = path.status if path.status == "CLOSED" else f"OPEN: {path.open_reason}"
        function = path.function.replace(".", "&#46;")
        cells = (
            path.id,
            f"`src/{path.module.replace('.', '/')}.py: {function}`",
            path.trigger,
            path.untrusted_inputs,
            path.model,
            path.output_use,
            "; ".join(path.privileges),
            path.network,
            path.guard,
            (
                f"{path.decision_point.value}: `{path.decision_function.replace('.', '&#46;')}`"
                if path.decision_function
                else path.decision_point.value
            ),
            state,
        )
        lines.append("| " + " | ".join(_cell(cell) for cell in cells) + " |")
    return "\n".join(lines) + "\n"
