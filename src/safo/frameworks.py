# SPDX-License-Identifier: Apache-2.0
"""Classify changed paths and check the mechanical evidence in a review receipt."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

from safo.bounded import MAX_BYTES

FRAMEWORKS = ("CIA", "STRIDE", "MITRE_ATTACK", "MITRE_ATLAS", "OWASP_LLM", "OWASP_WEB_API", "OWASP_CICD")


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
_WEB = re.compile(
    r"html|jinja|jsx|tsx|vue|svelte|api|routes?(?:[^a-z]|$)|(?:^|[^a-z])views?|http|graphql|auth|session|"
    r"web|site|hugo|nginx|caddy|"
    r"template|static|middleware|\.j2\b"
)
_CICD = re.compile(
    r"\.github/(?:actions|workflows)/|gitlab-ci|\.circleci/|azure-pipelines|jenkinsfile|bitbucket-pipelines|"
    r"\.buildkite/|\.travis\.yml|makefile|dockerfile|containerfile|justfile|release|deploy|"
    r"pyproject\.toml|package(?:-lock)?\.json|pnpm-lock\.yaml|yarn\.lock|cargo\.lock|go\.sum|"
    r"(?:^|/)requirements[^/]*\.txt|dependabot\.ya?ml"
)


def required_frameworks(paths: Sequence[str], *, enabled: Sequence[str] | None = None) -> tuple[str, ...]:
    """Return the ordered union for repository-relative paths, subject to the configured allowlist."""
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
        if _BOUNDARY.search(name):
            found.update(("STRIDE", "MITRE_ATTACK"))
        if _EXEC.search(name):
            found.add("MITRE_ATTACK")
        if _AI.search(name):
            found.update(("MITRE_ATLAS", "OWASP_LLM"))
        if _WEB.search(name):
            found.add("OWASP_WEB_API")
        if _CICD.search(name):
            found.update(("MITRE_ATTACK", "OWASP_CICD"))
    return tuple(key for key in FRAMEWORKS if key in found and key in allowed)


_IDS = {
    "MITRE_ATTACK": r"T1(?!000)[0-9]{3}(?:\.[0-9]{3})?",
    "MITRE_ATLAS": r"AML\.T0[0-9]{3}(?:\.0[0-9]{2})?",
    "OWASP_LLM": r"LLM(?:0[1-9]|10)",
    "OWASP_WEB_API": r"(?:A(?:0[1-9]|10)(?::202[15])?|API(?:[1-9]|10)(?::2023)?)",
    "OWASP_CICD": r"CICD-SEC-(?:[1-9]|10)",
}
_CANDIDATE = re.compile(r"(?i)(?<!\w)(?:AML[.:-]|CICD-SEC|(?:LLM|API|A|T)(?=[.:-]?\d))[\w.:-]*")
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
_SEVERITY = re.compile(r"(critical|high|medium|low)\b", re.I)
_DECL = re.compile(r"FRAMEWORKS(?:_COVERED)?:[ \t]*(.*)")
_NA = re.compile(r"([A-Z_]+)(?:\s*+:\s*+|\s++)N/A:\s*+(.*)")
_FINDING_NA = re.compile(r"(?:([A-Z_]+)(?:\s*+:\s*+|\s++))?N/A(?:\s*+:\s*+(.*)|\s*+\((.*)\))?")
_MARKER = re.compile(r"^(?:(?:#{1,6}|[-*+]|[0-9]+[.)])\s++)*+[*_`]*")
_PLAIN_FINDING = re.compile(r"(?:critical|high|medium|low)\b\s*+(?:[:-]|$)", re.I)
_HTML = re.compile(r"<!--|-->|<(/)?(blockquote|pre|code|details)(?=[\s/>]|$)(?(1)\s*>)", re.I)
_BREAK = re.compile(r"#{1,6}(?:\s|$)|(?:-\s*){3,}$|(?:\*\s*){3,}$|(?:_\s*){3,}$")


_PLACEHOLDER_WAIVERS = frozenset(
    {
        "not applicable",
        "no reason",
        "no reason given",
        "does not apply",
        "not needed",
        "not required",
        "none applicable",
    }
)


def _substantive(reason: str) -> bool:
    normalized = " ".join(re.findall(r"[^\W_]+", reason.casefold()))
    if not normalized or normalized in _PLACEHOLDER_WAIVERS:
        return False
    words = re.findall(r"[^\W_]+", reason.casefold().replace("n/a", " "))
    return (
        len("".join(reason.split())) >= 10
        and len(words) >= 2
        and any(word not in {"x", "none", "tbd", "todo"} for word in words)
    )


def _outside_html(line: str, stack: list[str]) -> str:
    """Track nested blocks, treating comment contents as opaque."""
    visible = []
    start = 0
    for tag in _HTML.finditer(line):
        if not stack:
            visible.append(line[start : tag.start()])
        if stack and stack[-1] == "<!--":
            if tag[0] == "-->":
                stack.pop()
        elif tag[0] == "<!--":
            stack.append("<!--")
        elif tag[2]:
            name = tag[2].lower()
            if not tag[1]:
                stack.append(name)
            elif stack and stack[-1] == name:
                stack.pop()
        start = tag.end()
    if not stack:
        visible.append(line[start:])
    return " ".join(visible).strip()


def _visible_lines(report: str) -> list[tuple[int, str]]:
    """Only top-level evidence counts. Track the opener's character and minimum closing length."""
    _size(report)
    if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|\r(?!\n)", report):
        raise FrameworkError("Invalid report control character")
    lines = []
    fence = ""
    quoted = False
    html: list[str] = []
    for number, raw in enumerate(report.split("\n"), 1):
        line = raw.strip()
        if fence:
            if line.startswith(fence) and not line.strip(fence[0]) and not raw.startswith(("    ", "\t")):
                fence = ""
            continue
        if html:
            lines.append((number, _outside_html(line, html)))
            continue
        if line.startswith(">"):
            quoted = bool(line.lstrip("> \t"))
            continue
        if not line or _BREAK.match(line):
            quoted = False
        if match := re.match(r"(?:`{3,}|~{3,})", line):
            quoted = False
            fence = match[0]
        elif not quoted and not re.match(r" {0,3}\t|    ", raw):
            lines.append((number, _outside_html(line, html)))
    if fence:
        raise FrameworkError("Close the report code fence")
    return lines


def _coverage(lines: list[tuple[int, str]], required: set[str]) -> set[str]:
    covered: set[str] = set()
    waived: set[str] = set()
    declared = False
    for _, line in lines:
        if match := _DECL.fullmatch(line):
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
                if key == "CIA":
                    raise FrameworkError("CIA can never be N/A")
                if key not in FRAMEWORKS or key in waived or not _substantive(reason):
                    raise FrameworkError("Give each N/A framework one substantive reason")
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


def _finding(cells: list[str], header: list[str], active: set[str]) -> None:
    def indices(name: str) -> Sequence[int]:
        return [header.index(name)] if name in header else range(len(cells))

    if header and len(header) != len(cells):
        raise FrameworkError("Match the finding table header width")
    if not any(cells[i] in _CIA for i in indices("CIA")):
        raise FrameworkError("Add CIA, Confidentiality, Integrity or Availability")
    if "STRIDE" in active and not any(cells[i] in _STRIDE for i in indices("STRIDE")):
        raise FrameworkError("Add a separate STRIDE category or STRIDE-prefixed letter")

    evidence = set()
    for i, cell in enumerate(cells):
        column = header[i] if header else ""
        if match := _FINDING_NA.fullmatch(cell):
            key = match[1] or column
            if key not in _IDS or (column in _IDS and column != key):
                raise FrameworkError("Identify the ID framework for N/A in its own cell")
            if not _substantive(match[2] or match[3] or ""):
                raise FrameworkError("Give finding-level N/A a substantive reason")
            evidence.add(key)
        for token in _CANDIDATE.finditer(cell):
            for key, pattern in _IDS.items():
                if re.fullmatch(pattern, token[0], re.ASCII):
                    if column in _IDS and column != key:
                        raise FrameworkError(f"Move the {key} ID to its own column")
                    evidence.add(key)
                    break
            else:
                raise FrameworkError("Replace malformed framework ID with a canonical ID")
    for key in _IDS:
        if key in active and key not in evidence:
            raise FrameworkError(f"Add a canonical {key} ID or explain N/A")


def validate_framework_coverage(report_text: str, required: Sequence[str]) -> FrameworkVerdict:
    """Return the first actionable error without echoing untrusted report contents."""
    try:
        names = _names(required)
        lines = _visible_lines(report_text)
        active = _coverage(lines, names)
        header: list[str] = []
        for number, line in lines:
            content = _MARKER.sub("", line)
            if "|" not in line:
                header = []
                if content == line and not _PLAIN_FINDING.match(line):
                    continue
            cells = _cells(content)
            if any(_SEVERITY.match(re.sub(r"[*_`]+", " ", cell).strip()) for cell in cells):
                try:
                    _finding(cells, header, active)
                except FrameworkError as exc:
                    raise FrameworkError(f"Line {number}: {exc}") from exc
            elif any(cell.lower() in {"severity", "sev"} for cell in cells):
                header = [cell.upper() for cell in cells]
    except FrameworkError as exc:
        return FrameworkVerdict((str(exc),))
    return FrameworkVerdict(())


def format_framework_prompt(paths: Sequence[str], *, enabled: Sequence[str] | None = None) -> str:
    """Build the Daybreak block without interpolating repository paths."""
    required = required_frameworks(paths, enabled=enabled)
    lines = [
        "FRAMEWORKS: " + ", ".join(required),
        "Return one top-level FRAMEWORKS_COVERED: line listing the covered names, separated by commas.",
        "For a verified exclusion replace the name with NAME N/A: reason (no commas or semicolons).",
        "CIA is mandatory and can never be N/A. Every N/A needs at least two words and 10 non-whitespace characters.",
        "Use a Markdown findings table with Severity (Critical, High, Medium, Low) and CIA.",
        "Use CIA, Confidentiality, Integrity or Availability.",
    ]
    if "STRIDE" in required:
        lines.append("Include a separate STRIDE column (full category or STRIDE-[STRIDE]) unless excluded.")
    for key, pattern in _IDS.items():
        if key in required:
            lines.append(
                f"Unless excluded, give each finding an ID for {key} matching {pattern} or a '{key} N/A: reason' cell."
            )
    return "\n".join(lines)
