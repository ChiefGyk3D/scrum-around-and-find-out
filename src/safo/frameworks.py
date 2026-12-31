# SPDX-License-Identifier: Apache-2.0
"""Classify changed paths and check the mechanical evidence in a review receipt."""

from __future__ import annotations

import html
import re
import unicodedata
from collections.abc import Collection, Sequence
from dataclasses import dataclass

from safo.bounded import MAX_BYTES

FRAMEWORKS = (
    "CIA",
    "STRIDE",
    "MITRE_ATTACK",
    "MITRE_ATLAS",
    "OWASP_LLM",
    "OWASP_AGENTIC",
    "OWASP_WEB_API",
    "OWASP_CICD",
)

OWASP_AGENTIC_RISKS: dict[str, str] = {
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse and Exploitation",
    "ASI03": "Identity and Privilege Abuse",
    "ASI04": "Agentic Supply Chain Vulnerabilities",
    "ASI05": "Unexpected Code Execution",
    "ASI06": "Memory and Context Poisoning",
    "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust Exploitation",
    "ASI10": "Rogue and Unbounded Agency",
}


class FrameworkError(ValueError):
    """The input cannot establish coverage."""


@dataclass(frozen=True)
class FrameworkVerdict:
    errors: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.errors

    def __bool__(self) -> bool:
        return self.ok


def _names(names: Sequence[str]) -> set[str]:
    if not isinstance(names, Sequence) or isinstance(names, str | bytes) or len(names) > len(FRAMEWORKS):
        raise FrameworkError("Expected a sequence of distinct framework names")
    if any(name not in FRAMEWORKS for name in names):
        raise FrameworkError("Unknown framework name")
    if "CIA" not in names:
        raise FrameworkError("CIA is mandatory")
    if len(set(names)) != len(names):
        raise FrameworkError("Duplicate framework name")
    return set(names)


def _size(value: str) -> int:
    if not isinstance(value, str) or len(value) > MAX_BYTES:
        raise FrameworkError("Expected bounded text")
    try:
        size = len(value.encode())
    except UnicodeError as exc:
        raise FrameworkError("Invalid UTF-8 text") from exc
    if size > MAX_BYTES:
        raise FrameworkError("Input exceeds byte limit")
    return size


# Match short words separately so that e.g. 'maintainer' does not trigger AI.
_BOUNDARY = re.compile(
    r"trust|boundar|auth|guard|hook|key[_-]?ux|approval|yubikey|passkey|review[_-]?gate|precheck|ipc|mcp|"
    r"framework|governance|access[_-]?control|rbac|abac|acl|gate|oidc|jwt|token|crypto|sign|key|vault|"
    r"container|podman|docker|bwrap|seccomp|selinux|apparmor|firewall|nftables|iptables|sudo|pam|ssh|"
    r"gpg|pgp|fido|perm|privilege|audit|policy|policies|exemption|sandbox|api|route|middleware|"
    r"security|socket|session|credential|secret"
)
_EXEC = re.compile(
    r"exec|subprocess|shell|command|runner|spawn|popen|credential|secret|token|passkey|yubikey|password|"
    r"hook|persist|audit|detect|codexrun|agyrun|clauderun|deploy|release|"
    r"(?:^|[^a-z])(?:host|env|environment|run|bash|sh|ps1)(?:[^a-z]|$)"
)
_AI = re.compile(
    r"codex|agyrun|claude|agyhook|poolguard|brief|prompt|llm|ollama|mcp|memory|agent|skill|gemini|"
    r"model|harness|memstore|(?:^|[^a-z])(?:ai|mem|pace)(?:[^a-z]|$)"
)
_AGENTIC = re.compile(
    r"agent|subagent|hook|agyhook|mcp|orchestrat|swarm|dispatch|skill|harness|memory|memstore|"
    r"codexrun|agyrun|clauderun|poolguard|rmguard|detachguard|netguard|denialbreaker|approvalbroker|"
    r"review[_-]?gate|run_workflow|guardlog|guardcapture|framework|tool[_-]?call|tool[_-]?use|"
    r"brief|prompt|(?:^|[^a-z])(?:guard|mem|llm)(?:[^a-z]|$)"
)
_WEB = re.compile(
    r"html|jinja|jsx|tsx|vue|svelte|api|routes?(?:[^a-z]|$)|(?:^|[^a-z])views?|http|graphql|auth|session|"
    r"web|site|hugo|nginx|caddy|"
    r"template|static|middleware|\.j2\b"
)
_IAC = re.compile(
    r"\.(?:tf|tfvars|hcl)$|(?:^|/)(?:infra|terraform|tofu|k8s|kubernetes|helm|ansible|pulumi)/|"
    r"docker-compose|compose\.ya?ml"
)
_CICD = re.compile(
    r"\.github/(?:actions|workflows)(?:/|$)|gitlab-ci|\.circleci/|azure-pipelines|jenkinsfile|bitbucket-pipelines|"
    r"\.buildkite/|\.travis\.yml|makefile|dockerfile|containerfile|justfile|release|deploy|"
    r"pyproject\.toml|package(?:-lock)?\.json|pnpm-lock\.yaml|yarn\.lock|cargo\.lock|go\.sum|"
    r"(?:^|/)requirements[^/]*\.txt|dependabot\.ya?ml"
)


def required_frameworks(paths: Sequence[str], *, enabled: Sequence[str] | None = None) -> tuple[str, ...]:
    """Return the ordered union for repository-relative paths, rejecting incomplete allowlists."""
    allowed = _names(FRAMEWORKS if enabled is None else enabled)
    if not isinstance(paths, Sequence) or isinstance(paths, str | bytes) or not paths:
        raise FrameworkError("Provide at least one changed path")
    found = {"CIA"}
    total = 0
    for path in paths:
        total += _size(path) + 1
        if (
            total > MAX_BYTES
            or not path.isprintable()
            or "\\" in path
            or re.match("[a-zA-Z]:", path)
            or any(part.strip() in {"", ".", ".."} for part in path.split("/"))
        ):
            raise FrameworkError("Expected bounded repository-relative paths without traversal")
        name = path.lower()
        if _IAC.search(name):
            found.update(("STRIDE", "MITRE_ATTACK", "OWASP_CICD"))
        if _BOUNDARY.search(name):
            found.update(("STRIDE", "MITRE_ATTACK"))
        if _EXEC.search(name):
            found.add("MITRE_ATTACK")
        if _AI.search(name):
            found.update(("MITRE_ATLAS", "OWASP_LLM"))
        if _AGENTIC.search(name):
            found.add("OWASP_AGENTIC")
        if _WEB.search(name):
            found.add("OWASP_WEB_API")
        if _CICD.search(name):
            found.update(("MITRE_ATTACK", "OWASP_CICD"))
    required = tuple(key for key in FRAMEWORKS if key in found)
    if missing := [key for key in required if key not in allowed]:
        raise FrameworkError("Enable required frameworks: " + ", ".join(missing))
    return required


_IDS = {
    "MITRE_ATTACK": r"T\d{4}(?:\.\d{3})?",
    "MITRE_ATLAS": r"AML\.T\d{4}(?:\.\d{3})?",
    "OWASP_LLM": r"LLM(?:0[1-9]|10)",
    "OWASP_AGENTIC": r"ASI(?:0[1-9]|10)",
    "OWASP_WEB_API": r"(?:A(?:0[1-9]|10):2021|API(?:[1-9]|10):2023)",
    "OWASP_CICD": r"CICD-SEC-(?:[1-9]|10)",
}
_CANDIDATE = re.compile(r"(?i)(?<!\w)(?:AML[.:-]|CICD-SEC|(?:LLM|ASI|API|A|T)(?=[.:-]?\d))[\w.:-]*")
_CIA = {"CIA", "Confidentiality", "Integrity", "Availability"}
_STRIDE = {
    *(f"STRIDE-{letter}" for letter in "STRIDE"),
    "Spoofing",
    "Tampering",
    "Repudiation",
    "Information Disclosure",
    "Denial of Service",
    "Elevation of Privilege",
}
_SEVERITY = re.compile(r"\b(critical|high|medium|low)\b", re.I)
_DECL = re.compile(r"FRAMEWORKS_COVERED:[ \t]*(.*)")
_NA = re.compile(r"([A-Z_]+)(?:\s*+:\s*+|\s++)N/A:\s*+(.*)")
_FINDING_NA = re.compile(r"(?:([A-Z_]+)(?:\s*+:\s*+|\s++))?N/A(?:\s*+:\s*+(.*)|\s*+\((.*)\))?")
_MARKER = re.compile(r"^(?:(?:#{1,6}|[-*+]|[0-9]+[.)])\s++)*+[*_`]*")
_REPORT_METADATA = re.compile(r"^(?:FRAMEWORKS_COVERED|COVERED|NOT COVERED|Stop rule)[*_]*\s*:", re.I)
_ZERO_ITEM = (
    rf"(?:\b(?:no|0|zero|none)\s+(?:open\s+)?{_SEVERITY.pattern}"
    rf"(?:\s+or\s+{_SEVERITY.pattern}(?=\s+findings?\b|[.\s]*$))?(?:\s+findings?)?"
    rf"|{_SEVERITY.pattern}(?:\s*/\s*{_SEVERITY.pattern})?(?:\s+findings?)?\s*[:=-]\s*(?:0|none|zero)\b)"
)
_ZERO_CLAUSE = re.compile(rf"{_ZERO_ITEM}\b(?!\.\d)", re.I)
_ZERO_COUNT = re.compile(rf"(?:(?:Result|open findings)\s*:\s*)?{_ZERO_ITEM}(?:\s*,\s*{_ZERO_ITEM})*\.?", re.I)
_HTML = re.compile(r"<(?:/?[A-Za-z]|[!?])|--!?>")
_PLACEHOLDER = re.compile(
    r"\b(?:no reason|not provided|no justification|unspecified|missing|omitted|without (?:reason|justification)|"
    r"not applicable|does not apply|not needed|not required|"
    r"n a|none|nothing|skip|skipped|tbd|todo|placeholder|unknown|irrelevant|unused|unneeded|deferred)\b"
)


def _substantive(reason: str) -> bool:
    if not reason.isascii():
        return False
    normalized = " ".join(re.findall(r"[^\W_]+", reason.casefold()))
    if _PLACEHOLDER.search(normalized):
        return False
    words = re.findall(r"[^\W\d_]{2,}", normalized)
    return len(words) >= 3 and len("".join(words)) >= 10


def _reject_invisible(text: str) -> None:
    if any(unicodedata.category(ch) in ("Cf", "Mn", "Me") for ch in text):
        raise FrameworkError("Invisible Unicode format characters are not allowed in review receipts")


def _decode_checked(text: str) -> str:
    try:
        decoded = html.unescape(text)
    except ValueError as exc:
        raise FrameworkError("Invalid HTML character reference") from exc
    _reject_invisible(decoded)
    return decoded


def _render_plain(text: str) -> str:
    """Render a severity scan copy, leaving framework names and evidence intact."""
    text = _decode_checked(unicodedata.normalize("NFKC", text))
    text = re.sub(r"\\([^\w\s])", r"\1", text)
    text = re.sub(r"\\(?=[^\W\d_])", "", text)
    # Start only at run boundaries so long punctuation runs take linear time.
    return re.sub(r"(?<=[^\W\d_])[*_~]++|(?<![*_~])[*_~]++(?=[^\W\d_])", "", text)


def _outside_inline_code(line: str) -> str:
    """Pair equal-length backtick runs without repeatedly scanning unmatched suffixes."""
    if "`" not in line:
        return line
    runs = list(re.finditer(r"`+", line))
    following: dict[int, int] = {}
    next_run: dict[int, int] = {}
    for i in reversed(range(len(runs))):
        width = len(runs[i][0])
        if width in next_run:
            following[i] = next_run[width]
        next_run[width] = i

    visible = []
    start = 0
    for i, run in enumerate(runs):
        if run.start() < start or i not in following:
            continue
        pos = run.start()
        while pos > start and line[pos - 1] == "\\":
            pos -= 1
        if (run.start() - pos) % 2:
            continue
        visible.append(line[start : run.start()])
        closing = runs[following[i]]
        # A backtick-wrapped severity label still marks a finding. Keep examples hidden.
        label = _render_plain(line[run.end() : closing.start()].strip())
        if _SEVERITY.fullmatch(label.rstrip(":")):
            visible.append(label)
        start = closing.end()
    visible.append(line[start:])
    return " ".join(visible).strip()


def _visible_lines(report: str) -> list[tuple[int, str, bool]]:
    """Keep the original declaration position before stripping indentation or inline code."""
    _size(report)
    _reject_invisible(report)
    _decode_checked(report)
    if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|\r(?!\n)", report):
        raise FrameworkError("Invalid report control character")
    lines = []
    fence = ""
    for number, raw in enumerate(report.split("\n"), 1):
        line = raw.strip(" \t\r")
        indented = re.match(r" {0,3}\t|    ", raw)
        if fence:
            if line.startswith(fence) and not line.strip(fence[0]) and not indented:
                fence = ""
            continue
        if not indented and (match := re.match(r"`{3,}+(?=[^`]*$)|~{3,}", line)):
            fence = match[0]
            continue
        visible = _outside_inline_code(line)
        if _HTML.search(visible):
            raise FrameworkError("raw HTML markup is not allowed in review receipts")
        if not line.startswith(">"):
            lines.append((number, visible, raw.startswith("FRAMEWORKS_COVERED:")))
    if fence:
        raise FrameworkError("Close the report code fence")
    return lines


def _check_waiver(key: str, reason: str, approved: Collection[str]) -> None:
    if key == "CIA":
        raise FrameworkError("CIA can never be N/A")
    if key not in FRAMEWORKS or key not in approved:
        raise FrameworkError("N/A requires explicit caller approval for that framework")
    if not _substantive(reason):
        raise FrameworkError("Give each N/A framework a substantive reason")


def _coverage(lines: list[tuple[int, str, bool]], required: set[str], approved: Collection[str]) -> set[str]:
    covered: set[str] = set()
    waived: set[str] = set()
    declared = False
    for _, line, declaration in lines:
        if declaration and (match := _DECL.fullmatch(line)):
            if declared:
                raise FrameworkError("Provide exactly one FRAMEWORKS_COVERED line")
            declared = True
            entries = re.split(r"[,;]", match[1])
        elif re.match(r"[A-Z_]+[ \t:]+N/A\b", line):
            entries = [line]
        else:
            continue
        for entry in entries:
            if waiver := _NA.fullmatch(entry.strip()):
                key, reason = waiver.groups()
                _check_waiver(key, reason, approved)
                if key in waived:
                    raise FrameworkError(f"Duplicate waiver for {key}")
                waived.add(key)
            else:
                keys = entry.split()
                if not keys or any(key not in FRAMEWORKS for key in keys):
                    raise FrameworkError("Use canonical framework names or NAME N/A: reason")
                for key in keys:
                    if key in covered:
                        raise FrameworkError(f"Duplicate coverage for {key}")
                    covered.add(key)
    if not declared:
        raise FrameworkError("Add a FRAMEWORKS_COVERED: line outside code blocks")
    for key in FRAMEWORKS:
        if key in covered and key in waived:
            raise FrameworkError(f"Choose coverage or N/A for {key}")
        if key in required and key not in covered | waived:
            raise FrameworkError(f"Add {key} to FRAMEWORKS_COVERED")
    return required - waived


def _cells(line: str) -> list[str]:
    return [
        cell.strip().strip("*`").strip() for cell in re.split(r"(?<!\\)\|", line.removeprefix("|").removesuffix("|"))
    ]


_FILLER = {
    "note",
    "notes",
    "info",
    "misc",
    "item",
    "items",
    "issue",
    "issues",
    "finding",
    "findings",
    "detail",
    "details",
    "comment",
    "comments",
    "description",
    "remark",
    "remarks",
    "summary",
    "entry",
    "row",
    "cell",
    "see",
    "ref",
    "refs",
    "link",
    "general",
    "other",
    "yes",
    "no",
    "ok",
    "pass",
    "fail",
    "true",
    "false",
}
_METADATA = re.compile(r"\b(?:" + "|".join(map(re.escape, sorted(_CIA | _STRIDE | set(FRAMEWORKS)))) + r")\b", re.I)


def _context_words(cell: str) -> set[str]:
    text = unicodedata.normalize("NFKC", cell)
    text = _METADATA.sub(" ", _CANDIDATE.sub(" ", text))
    text = " ".join(re.findall(r"[^\W\d_]+", _SEVERITY.sub(" ", text.replace("_", " ")).casefold()))
    if _PLACEHOLDER.search(text):
        return set()
    return {word for word in text.split() if len(word) >= 3 and word not in _FILLER}


def _finding(cells: list[str], header: list[str], active: set[str], approved: Collection[str]) -> None:
    def indices(name: str) -> Sequence[int]:
        return [header.index(name)] if name in header else range(len(cells))

    if header and len(header) != len(cells):
        raise FrameworkError("Match the finding table header width")
    if not any(cells[i] in _CIA for i in indices("CIA")):
        raise FrameworkError("Add CIA, Confidentiality, Integrity or Availability")
    evidence = set()
    cited = False
    context: set[str] = set()
    for i, cell in enumerate(cells):
        column = header[i] if header else ""
        if cell.upper().startswith("STRIDE-") and cell not in _STRIDE:
            raise FrameworkError("Use a canonical STRIDE category")
        waiver = _FINDING_NA.fullmatch(cell)
        if waiver:
            key = waiver[1] or column
            if key not in FRAMEWORKS or (column in FRAMEWORKS and column != key):
                raise FrameworkError("Identify the framework for N/A in its own cell")
            _check_waiver(key, waiver[2] or waiver[3] or "", approved)
            evidence.add(key)
        else:
            context.update(_context_words(cell))
        for token in _CANDIDATE.finditer(cell):
            for key, pattern in _IDS.items():
                if re.fullmatch(pattern, token[0], re.ASCII):
                    if column in _IDS and column != key:
                        raise FrameworkError(f"Move the {key} ID to its own column")
                    if not waiver:
                        evidence.add(key)
                        cited = True
                    break
            else:
                raise FrameworkError("Replace malformed framework ID with a canonical ID")
    if "STRIDE" in active and "STRIDE" not in evidence and not any(cells[i] in _STRIDE for i in indices("STRIDE")):
        raise FrameworkError("Add a separate STRIDE category or STRIDE-prefixed letter")

    if cited and (len(context) < 2 or sum(map(len, context)) < 10):
        raise FrameworkError("Add a technique name or finding description alongside the IDs")
    for key in _IDS:
        if key in active and key not in evidence:
            raise FrameworkError(f"Add a canonical {key} ID or explain N/A")


def validate_framework_coverage(
    report_text: str, required: Sequence[str], *, approved_waivers: Collection[str] | None = None
) -> FrameworkVerdict:
    """Return the first actionable error without echoing untrusted report contents."""
    try:
        names = _names(required)
        lines = _visible_lines(report_text)
        if isinstance(approved_waivers, str | bytes):
            raise FrameworkError("Provide a collection of approved framework names")
        approved = frozenset(approved_waivers or ())
        active = _coverage(lines, names, approved)
        header: list[str] = []
        for number, line, _ in lines:
            content = _MARKER.sub("", unicodedata.normalize("NFKC", line))
            # Keep existing word boundaries too, e.g. risk_High and open_findings.
            views = (content.replace("_", " "), _render_plain(content))
            if _REPORT_METADATA.match(content):
                header = []
                if not any(_SEVERITY.search(_ZERO_CLAUSE.sub(" ", view)) for view in views):
                    continue
            if "|" in line:
                cells = _cells(_MARKER.sub("", line))
                normalized = [unicodedata.normalize("NFKC", cell) for cell in cells]
                if not any(
                    _SEVERITY.search(cell.replace("_", " ")) or _SEVERITY.search(_render_plain(cell))
                    for cell in normalized
                ):
                    if any(cell.lower() in {"severity", "sev"} for cell in normalized):
                        header = [cell.upper() for cell in normalized]
                    continue
            else:
                header = []
                # Only a complete summary can exempt a plain line from finding checks.
                if not any(_SEVERITY.search(view) for view in views) or any(
                    _ZERO_COUNT.fullmatch(view) for view in views
                ):
                    continue
                cells = [line]
            try:
                _finding(cells, header, active, approved)
            except FrameworkError as exc:
                raise FrameworkError(f"Line {number}: {exc}") from exc
    except FrameworkError as exc:
        return FrameworkVerdict((str(exc),))
    return FrameworkVerdict(())


def format_framework_prompt(paths: Sequence[str], *, enabled: Sequence[str] | None = None) -> str:
    """Build the Daybreak block without interpolating repository paths."""
    required = required_frameworks(paths, enabled=enabled)
    lines = [
        "FRAMEWORKS: " + ", ".join(required),
        "Return one top-level FRAMEWORKS_COVERED: line listing the covered names, separated by commas.",
        "Only for a caller-approved exclusion replace the name with NAME N/A: reason (no commas or semicolons).",
        "CIA is mandatory and can never be N/A. Use ASCII waiver reasons with at least three words and 10 letters.",
        "Avoid placeholder reasons and raw HTML tags or comments. Put examples in code blocks.",
        "Use a Markdown findings table with Severity (Critical, High, Medium, Low) and CIA.",
        "Use CIA, Confidentiality, Integrity or Availability.",
        "Describe each row citing IDs with two or more distinct words of 3+ letters totaling 10+ letters.",
    ]
    if "STRIDE" in required:
        lines.append("Include a separate STRIDE column (full category or STRIDE-[STRIDE]) unless excluded.")
    for key, pattern in _IDS.items():
        if key in required:
            lines.append(
                f"Unless excluded, give each finding an ID for {key} matching {pattern} "
                f"or a caller-approved '{key} N/A: reason' cell."
            )
    return "\n".join(lines)
