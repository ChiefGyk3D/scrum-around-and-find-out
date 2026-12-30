# SPDX-License-Identifier: Apache-2.0
"""The changed-path policy and the evidence contract are independent checks."""

import pytest

from safo.bounded import MAX_BYTES
from safo.frameworks import (
    FRAMEWORKS,
    OWASP_AGENTIC_RISKS,
    FrameworkError,
    format_framework_prompt,
    required_frameworks,
    validate_framework_coverage,
)

AI = ("MITRE_ATLAS", "OWASP_LLM")
AGENTIC = "OWASP_AGENTIC"
WEB = "OWASP_WEB_API"
ATTACK = "MITRE_ATTACK"
CI = "OWASP_CICD"


@pytest.mark.parametrize(
    ("surface", "expected"),
    [
        (surface, expected)
        for expected, surfaces in [
            (
                ("STRIDE", ATTACK),
                "trust_boundary guard hook auth key_ux approval yubikey review_gate clone_guard precheck "
                "ipc mcp podman audit policy exemptions sandbox api routes middleware security container "
                "framework frameworks rbac abac acl policies gate hooks oauth oidc jwt session token crypto "
                "sign key secret vault docker bwrap seccomp selinux apparmor firewall nftables iptables sudo "
                "pam ssh gpg pgp fido exemption perm permission privilege",
            ),
            (
                (ATTACK,),
                "host exec subprocess env .env environment shell runner credentials secrets hooks "
                "persistence audit detection Containerfile Dockerfile podman .github/workflows/check.yml",
            ),
            (
                AI,
                "codexrun agyrun clauderun agyhook poolguard pace brief prompt llm ollama mcp mem memory agent "
                ".agents/foo skills/test model_router",
            ),
            (
                (AGENTIC,),
                "agent subagent hook hooks agyhook mcp orchestration swarm dispatch skill harness memory memstore "
                "codexrun agyrun clauderun poolguard denialbreaker approvalbroker review_gate run_workflow "
                "tool_call tool_use brief prompt",
            ),
            (
                (WEB,),
                "x.html x.jinja x.j2 x.jsx x.tsx x.vue x.svelte api/v1 routes/x views/x http graphql "
                "oauth auth session web site/index hugo nginx caddy templates static",
            ),
            (
                (CI, ATTACK),
                ".github/workflows/test.yml .github/actions/test/action.yml Makefile scripts/release scripts/deploy",
            ),
        ]
        for surface in surfaces.split()
    ],
)
def test_surface(surface: str, expected: tuple[str, ...]) -> None:
    result = required_frameworks([surface.upper() + ".py"])
    assert result[0] == "CIA"
    assert set(expected) <= set(result)


def test_union_order_and_allowlist() -> None:
    paths = ["mcp/server.py", ".github/workflows/build.yml", "views/index.html"]
    assert required_frameworks(paths + paths[::-1]) == FRAMEWORKS
    assert required_frameworks(paths, enabled=FRAMEWORKS[::-1]) == FRAMEWORKS
    assert required_frameworks(["agent.py"], enabled=["CIA", *AI, AGENTIC]) == ("CIA", *AI, AGENTIC)
    for missing in FRAMEWORKS[1:]:
        enabled = [key for key in FRAMEWORKS if key != missing]
        with pytest.raises(FrameworkError, match=missing):
            required_frameworks(paths, enabled=enabled)
    with pytest.raises(FrameworkError, match="MITRE_ATTACK"):
        format_framework_prompt(paths, enabled=["STRIDE", "CIA"])
    assert required_frameworks(["src/util.py"]) == ("CIA",)


@pytest.mark.parametrize("bad", [[], ["STRIDE"], ["CIA", "other"], ["CIA", "CIA"], "CIA"])
def test_invalid_config(bad: list[str]) -> None:
    with pytest.raises(FrameworkError):
        format_framework_prompt(["src/tool.py"], enabled=bad)
    assert not validate_framework_coverage("FRAMEWORKS_COVERED: CIA", bad).ok


@pytest.mark.parametrize(
    "paths",
    [
        [],
        "auth",
        [""],
        [" "],
        [".."],
        ["x/../y"],
        ["./x"],
        ["a//b"],
        ["a/"],
        ["/etc"],
        ["C:/x"],
        ["..\\x"],
        ["x\x00"],
        ["x\n"],
        ["\ud800"],
        ["auth", "../x"],
        ["é" * (MAX_BYTES // 2 + 1)],
    ],
)
def test_invalid_paths(paths: list[str]) -> None:
    with pytest.raises(FrameworkError):
        required_frameworks(paths)


@pytest.mark.parametrize(
    ("path", "tags"),
    [
        ("agent.py", "AML.T0010.001 | LLM01 | ASI01"),
        ("auth/api.py", "Spoofing | T1195.002 | API1:2023"),
        (".github/workflows/test.yml", "T1195.002 | CICD-SEC-4"),
        ("src/util.py", "Utility"),
        ("mcp.py", "STRIDE-T | T1195.002 | AML.T0010 | LLM10 | ASI02"),
        ("src/safo/orchestrator.py", "ASI07"),
    ],
)
def test_prompt_roundtrip(path: str, tags: str) -> None:
    required = required_frameworks([path])
    prompt = format_framework_prompt([path])
    assert prompt.splitlines()[0] == "FRAMEWORKS: " + ", ".join(required)
    assert path not in prompt
    report = (
        "FRAMEWORKS_COVERED: "
        + ", ".join(required)
        + f"\n| High | Integrity | {tags} | Untrusted input changes configuration |"
    )
    assert validate_framework_coverage(report, required).ok


@pytest.mark.parametrize(
    "declaration",
    [
        "FRAMEWORKS_COVERED: CIA, STRIDE N/A: read only documentation",
        "FRAMEWORKS_COVERED: CIA\nSTRIDE: N/A: no boundary change",
        "FRAMEWORKS_COVERED: CIA; STRIDE: N/A: only documentation changed",
    ],
)
def test_exclusions(declaration: str) -> None:
    required = ["CIA", "STRIDE"]
    assert not validate_framework_coverage(declaration, required).ok
    assert validate_framework_coverage(declaration + "\nMedium | CIA", required, approved_waivers=("STRIDE",)).ok


@pytest.mark.parametrize("reason", ["reason was not provided", "no reason"])
@pytest.mark.parametrize("approved", [None, ("STRIDE",)])
def test_placeholder_waiver(reason: str, approved: tuple[str, ...] | None) -> None:
    report = f"FRAMEWORKS_COVERED: CIA, STRIDE N/A: {reason}"
    assert not validate_framework_coverage(report, ["CIA", "STRIDE"], approved_waivers=approved).ok


def test_cia_never_waived() -> None:
    for report in (
        "FRAMEWORKS_COVERED: CIA N/A: read only documentation",
        "FRAMEWORKS_COVERED: CIA\nHigh | CIA | CIA N/A: read only documentation",
    ):
        assert not validate_framework_coverage(report, ["CIA"], approved_waivers=("CIA",)).ok


@pytest.mark.parametrize(
    "severity", ["🔴 High", "[High]", "**High**", "\uff28\uff49\uff47\uff48", "Risk (low)", "__High__"]
)
def test_decorated_severity(severity: str) -> None:
    report = f"FRAMEWORKS_COVERED: CIA\n| Severity | CIA |\n| --- | --- |\n| {severity} | missing |"
    assert not validate_framework_coverage(report, ["CIA"]).ok
    assert validate_framework_coverage(report.replace("missing", "Integrity"), ["CIA"]).ok


@pytest.mark.parametrize("line", ["High | missing", "| 🔴 High | missing |", "High: missing", "# High: missing"])
def test_quote_heading_ends_before_finding(line: str) -> None:
    assert not validate_framework_coverage(f"FRAMEWORKS_COVERED: CIA\n> ## Context\n{line}", ["CIA"]).ok


@pytest.mark.parametrize("marker", ["FRAMEWORKS:", "frameworks_covered:", "FRAMEWORKS_COVERED :"])
def test_canonical_marker(marker: str) -> None:
    assert not validate_framework_coverage(marker + " CIA", ["CIA"]).ok


@pytest.mark.parametrize(
    "report",
    [
        "",
        "FRAMEWORKS_COVERED: CIA N/A: reason",
        "FRAMEWORKS_COVERED: CIA\nCIA: N/A: reason",
        "FRAMEWORKS_COVERED: CIA, STRIDE N/A:   ",
        "FRAMEWORKS_COVERED: CIA\nSTRIDE N/A: ...",
        "FRAMEWORKS_COVERED: CIA, STRIDE\nSTRIDE N/A: reason",
        "FRAMEWORKS_COVERED: CIA\nFRAMEWORKS_COVERED: CIA",
        "FRAMEWORKS_COVERED: CIA, UNKNOWN",
        "FRAMEWORKS_COVERED: CIA\x00",
        "FRAMEWORKS_COVERED: CIA\n" + "a" * MAX_BYTES,
        "> FRAMEWORKS_COVERED: CIA",
        " FRAMEWORKS_COVERED: CIA",
        "\tFRAMEWORKS_COVERED: CIA",
        "`example` FRAMEWORKS_COVERED: CIA",
        "```\n    FRAMEWORKS_COVERED: CIA\n```",
        "<!--\nFRAMEWORKS_COVERED: CIA\n-->",
        "```md\nFRAMEWORKS_COVERED: CIA\n```",
        "~~~~\n~~~\nFRAMEWORKS_COVERED: CIA\n~~~~",
        "FRAMEWORKS_COVERED: CIA\n```\nHigh | missing",
    ],
)
def test_invalid_receipt(report: str) -> None:
    assert not validate_framework_coverage(report, ["CIA"]).ok


@pytest.mark.parametrize("indent", ["    ", "\t"])
def test_indented_fence_does_not_hide_finding(indent: str) -> None:
    report = f"FRAMEWORKS_COVERED: CIA\n{indent}```\nHigh: arbitrary code execution\n{indent}```"
    verdict = validate_framework_coverage(report, ["CIA"])
    assert not verdict.ok
    assert verdict.errors[0].startswith("Line 3:")


def test_fences_are_ignored() -> None:
    report = "~~~md\nFRAMEWORKS_COVERED: UNKNOWN\nHigh | bad\n~~~~\nFRAMEWORKS_COVERED: CIA"
    assert validate_framework_coverage(report, ["CIA"]).ok


@pytest.mark.parametrize(
    "category",
    [
        "STRIDE-S",
        "STRIDE-T",
        "STRIDE-R",
        "STRIDE-I",
        "STRIDE-D",
        "STRIDE-E",
        "Spoofing",
        "Tampering",
        "Repudiation",
        "Information Disclosure",
        "Denial of Service",
        "Elevation of Privilege",
    ],
)
def test_stride_categories(category: str) -> None:
    report = f"FRAMEWORKS_COVERED: CIA STRIDE\n| **Critical** | Integrity | {category} |"
    assert validate_framework_coverage(report, ["CIA", "STRIDE"]).ok


@pytest.mark.parametrize(
    "row",
    [
        "High | Confidentiality",
        "Low | Integrity",
        "Medium | CIA | X",
        "Critical | CC | STRIDE-T",
        "high | BAD | STRIDE-S",
        "Low | CIA | STRIDE-D\nHigh | Availability",
        "Low | CIA N/A | STRIDE-D",
    ],
)
def test_every_finding_needs_distinct_tags(row: str) -> None:
    assert not validate_framework_coverage("FRAMEWORKS_COVERED: CIA STRIDE\n" + row, ["CIA", "STRIDE"]).ok


def test_respect_columns() -> None:
    report = "FRAMEWORKS_COVERED: CIA STRIDE\n|Severity|CIA|STRIDE|Title|\n|---|---|---|---|\n|High|CIA|bad|STRIDE-T|"
    assert not validate_framework_coverage(report, ["CIA", "STRIDE"]).ok


@pytest.mark.parametrize(
    "bad",
    [
        "T1",
        "LLM999",
        "API1",
        "A01",
        "A01:2025",
        "CICD-SEC-99",
        "CICD-SEC-01",
        "API01",
        "API1:2021",
        "A01:2023",
        "T99",
        "T12345",
        "T1234.12",
        "T0001.1234",
        "T1234x",
        "AML.T99999",
        "AML.T0010.12",
        "LLM99",
        "LLM1",
        "LLM00",
        "ASI00",
        "ASI1",
        "ASI11",
        "ASI99",
        "asi01",
        "ASI01x",
        "ASI\uff10\uff11",
        "A1",
        "A01:1900",
        "A11",
        "API00",
        "API11",
        "API1:202",
        "CICD-SEC-11",
        "CICD-SEC-0",
        "t1234",
        "T\uff11\uff12\uff13\uff14",
    ],
)
def test_bad_citations_even_when_optional(bad: str) -> None:
    verdict = validate_framework_coverage(
        f"FRAMEWORKS_COVERED: CIA\nHigh | CIA | T1234 | {bad} | Untrusted input", ["CIA"]
    )
    assert not verdict.ok
    assert "malformed" in verdict.errors[0]


@pytest.mark.parametrize("web", ["API1:2023", "API10:2023", "A01:2021", "A10:2021"])
def test_all_ids(web: str) -> None:
    report = "FRAMEWORKS_COVERED: " + ", ".join(FRAMEWORKS)
    report += (
        f"\nLow | Availability | STRIDE-D | T1195.002, AML.T0010 LLM01 ASI08 {web} CICD-SEC-4 | Dependency substitution"
    )
    assert validate_framework_coverage(report, FRAMEWORKS).ok


@pytest.mark.parametrize("asi", [f"ASI{i:02d}" for i in range(1, 11)])
def test_owasp_agentic_all_ten_ids(asi: str) -> None:
    assert asi in OWASP_AGENTIC_RISKS
    report = f"FRAMEWORKS_COVERED: CIA, OWASP_AGENTIC\nHigh | Integrity | {asi} | Agentic boundary violation"
    assert validate_framework_coverage(report, ["CIA", AGENTIC]).ok


def test_owasp_agentic_missing_id_and_waiver() -> None:
    required = ["CIA", AGENTIC]
    report = "FRAMEWORKS_COVERED: CIA, OWASP_AGENTIC\nHigh | Integrity | Unchecked tool execution"
    verdict = validate_framework_coverage(report, required)
    assert not verdict.ok
    assert "OWASP_AGENTIC" in verdict.errors[0]
    waived = report + " | OWASP_AGENTIC N/A: no agent tool boundary touched"
    assert not validate_framework_coverage(waived, required).ok
    assert validate_framework_coverage(waived, required, approved_waivers=(AGENTIC,)).ok


def test_missing_evidence_is_local_to_row_and_framework() -> None:
    report = (
        "FRAMEWORKS_COVERED: CIA MITRE_ATTACK\nLow | CIA | T1234 Tool misuse\n"
        "High | Integrity | AML.T0010 Model substitution"
    )
    verdict = validate_framework_coverage(report, ["CIA", ATTACK])
    assert verdict.errors == ("Line 3: Add a canonical MITRE_ATTACK ID or explain N/A",)
    assert not validate_framework_coverage(report + " | MITRE_ATTACK N/A: no matching technique", ["CIA", ATTACK]).ok
    assert validate_framework_coverage(
        report + " | MITRE_ATTACK N/A: no matching technique", ["CIA", ATTACK], approved_waivers=(ATTACK,)
    ).ok


def test_no_findings_still_needs_coverage() -> None:
    assert validate_framework_coverage("FRAMEWORKS_COVERED: CIA", ["CIA", CI]).errors == (
        "Add OWASP_CICD to FRAMEWORKS_COVERED",
    )
    assert validate_framework_coverage("FRAMEWORKS_COVERED: CIA OWASP_CICD\nNo findings.", ["CIA", CI]).ok


def test_named_id_column() -> None:
    report = "FRAMEWORKS_COVERED: CIA MITRE_ATTACK\nSeverity | CIA | MITRE_ATTACK\n--- | --- | ---\nHigh | CIA | "
    assert not validate_framework_coverage(report + "N/A", ["CIA", ATTACK]).ok
    assert not validate_framework_coverage(report + "N/A (no matching technique)", ["CIA", ATTACK]).ok
    assert validate_framework_coverage(
        report + "N/A (no matching technique)", ["CIA", ATTACK], approved_waivers=(ATTACK,)
    ).ok
    assert not validate_framework_coverage(report + "AML.T0001", ["CIA", ATTACK]).ok


@pytest.mark.parametrize("tag", ["Confidentiality", "Integrity", "Availability", "CIA"])
def test_cia_tags(tag: str) -> None:
    assert validate_framework_coverage(f"FRAMEWORKS_COVERED: CIA\nLow | {tag}", ["CIA"]).ok


@pytest.mark.parametrize("row", ["__High__ | invalid", "Critical | C/IA", "Medium | N/A", "Low | I/I"])
def test_invalid_cia(row: str) -> None:
    assert not validate_framework_coverage("FRAMEWORKS_COVERED: CIA\n" + row, ["CIA"]).ok


def test_missing_id_and_unrelated_na() -> None:
    required = ["CIA", *AI]
    report = "FRAMEWORKS_COVERED: CIA MITRE_ATLAS OWASP_LLM\nLow | CIA | AML.T0010 Model substitution | "
    assert not validate_framework_coverage(report + "N/A", required).ok
    assert not validate_framework_coverage(report + "MITRE_ATTACK N/A: no matching technique", required).ok
    assert not validate_framework_coverage(report + "OWASP_LLM N/A: no model calls", required).ok
    assert validate_framework_coverage(
        report + "OWASP_LLM N/A: no model calls", required, approved_waivers=("OWASP_LLM",)
    ).ok


@pytest.mark.parametrize(
    "path",
    [
        "src/safo/frameworks.py",
        "src/safo/rbac.py",
        "src/safo/guardlog.py",
        "src/safo/guard.py",
        "src/safo/guardcapture.py",
    ],
)
def test_policy_surfaces(path: str) -> None:
    req = set(required_frameworks([path]))
    assert {"CIA", "STRIDE", ATTACK} <= req
    if "rbac" not in path:
        assert AGENTIC in req


def test_agentic_guard_boundary_does_not_match_unrelated_substring() -> None:
    assert AGENTIC not in required_frameworks(["src/lifeguardian.py"])


@pytest.mark.parametrize(
    "path",
    [
        ".gitlab-ci.yml",
        ".gitlab-ci/build.yml",
        "gitlab-ci",
        ".circleci/config.yml",
        "azure-pipelines.yml",
        "Jenkinsfile",
        "bitbucket-pipelines.yml",
        ".buildkite/pipeline.yml",
        ".travis.yml",
        "Makefile",
        "Dockerfile",
        "Containerfile",
        "Justfile",
        "pyproject.toml",
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "Cargo.lock",
        "go.sum",
        "requirements.txt",
        "deps/requirements-dev.txt",
        ".github/dependabot.yml",
    ],
)
def test_supply_chain(path: str) -> None:
    assert {"CIA", ATTACK, CI} <= set(required_frameworks([path]))


@pytest.mark.parametrize(
    "line",
    [
        "- High: remote code execution",
        "- Finding:\n    High: arbitrary code execution",
        "- Finding:\n\tHigh: arbitrary code execution",
        "* Critical: issue",
        "1. **High** issue",
        "### High - issue",
        "- **High:** issue | missing",
        "Critical: issue",
        "+ __High__ issue",
    ],
)
def test_untagged_findings(line: str) -> None:
    assert not validate_framework_coverage("FRAMEWORKS_COVERED: CIA\n" + line, ["CIA"]).ok


@pytest.mark.parametrize(
    "line",
    [
        "No Critical or High findings",
        "open_findings: Critical=0, High=0",
        "High: none",
        "Result: 0 H**igh** findings",
        "Low findings: 0",
        "Result: 0 Critical, 0 High findings.\nStop rule: S1 (zero Critical or High findings)",
        "Critical/High: 0",
        "No open High findings, zero Medium, none Low",
        "Stop rule: S1 | zero High findings",
    ],
)
def test_clean_summary(line: str) -> None:
    assert validate_framework_coverage("FRAMEWORKS_COVERED: CIA\n" + line, ["CIA"]).ok


@pytest.mark.parametrize("mark", ["\u200b", "\u034f", "\u20dd", "&#x200B;", "&#x034F;", "&#x20DD;", "\uff06#x200B;"])
def test_disallowed_unicode_in_severity(mark: str) -> None:
    verdict = validate_framework_coverage(f"FRAMEWORKS_COVERED: CIA\nH{mark}igh: arbitrary code execution", ["CIA"])
    assert not verdict.ok
    assert verdict.errors == ("Invisible Unicode format characters are not allowed in review receipts",)


def test_invisible_entity_in_fenced_example() -> None:
    report = "FRAMEWORKS_COVERED: CIA\n```\n&#x200B;\n```"
    assert not validate_framework_coverage(report, ["CIA"]).ok


def test_unquoted_coverage_after_quote() -> None:
    report = "> Reviewed evidence\nFRAMEWORKS_COVERED: CIA"
    assert validate_framework_coverage(report, ["CIA"]).ok
    assert not validate_framework_coverage(report + "\n\nFRAMEWORKS_COVERED: CIA", ["CIA"]).ok


@pytest.mark.parametrize(
    "report",
    [
        "FRAMEWORKS_COVERED: CIA\n<strong>High</strong> | missing evidence",
        "<div hidden>\nFRAMEWORKS_COVERED: CIA\n</div>",
        "<details\n>FRAMEWORKS_COVERED: CIA</details>",
        "FRAMEWORKS_COVERED: CIA\nHigh | CIA | T1195.002 | <span></span>",
        "FRAMEWORKS_COVERED: CIA\n<!-- note -->",
        "FRAMEWORKS_COVERED: CIA\n-->",
        "FRAMEWORKS_COVERED: CIA\n--!>",
        "FRAMEWORKS_COVERED: CIA\n> <br/>",
        "FRAMEWORKS_COVERED: CIA\n<!DOCTYPE html>",
        "FRAMEWORKS_COVERED: CIA\n<?xml?>",
        "FRAMEWORKS_COVERED: CIA\n</custom-tag>",
        "FRAMEWORKS_COVERED: CIA\n`<div>",
        "FRAMEWORKS_COVERED: CIA\n`safe` <div> `safe`",
    ],
)
def test_raw_html_rejected(report: str) -> None:
    verdict = validate_framework_coverage(report, ["CIA"])
    assert verdict.ok is False
    assert verdict.errors == ("raw HTML markup is not allowed in review receipts",)


@pytest.mark.parametrize(
    "example",
    [
        "High | Integrity | T1195.002 | Dependency substitution",
        "```html\n<div hidden>\nFRAMEWORKS_COVERED: UNKNOWN\nHigh | missing\n</div>\n```",
        "```html\n    <!-- example -->\n```",
        "`<strong>High</strong> | missing evidence`",
        "See ``<span title='`'>`` for the example.",
    ],
)
def test_plain_markdown_and_code_examples(example: str) -> None:
    assert validate_framework_coverage("FRAMEWORKS_COVERED: CIA\n" + example, ["CIA"]).errors == ()


def test_inline_code_is_not_evidence() -> None:
    assert not validate_framework_coverage("`FRAMEWORKS_COVERED: CIA`", ["CIA"]).ok
    assert not validate_framework_coverage("FRAMEWORKS_COVERED: CIA\nHigh | CIA | T1195.002 | `<span>`", ["CIA"]).ok


@pytest.mark.parametrize("separator", ["", "## Review", "---", "```\n```"])
def test_quote_terminator(separator: str) -> None:
    assert validate_framework_coverage(f"> evidence\n{separator}\nFRAMEWORKS_COVERED: CIA", ["CIA"]).ok


@pytest.mark.parametrize(
    "reason",
    [
        "x",
        "none",
        "tbd",
        "n/a",
        "todo",
        "unexplained",
        "two words",
        "todo todo todo",
        "checked diff",
        "no reason provided",
        "reason was n\u03bft provided",
        "only résumé text changed",
        "evidence not provided",
        "review scope unspecified",
        "review evidence missing",
        "review evidence omitted",
        "excluded without reason",
        "excluded without justification",
        "a b documentation",
        *[
            f"review marked {phrase} for this change"
            for phrase in (
                "NO JUSTIFICATION",
                "not applicable",
                "n/a",
                "none",
                "nothing",
                "skip",
                "skipped",
                "tbd",
                "todo",
                "placeholder",
                "unknown",
                "irrelevant",
                "unused",
                "unneeded",
                "deferred",
            )
        ],
    ],
)
def test_invalid_reasons(reason: str) -> None:
    assert not validate_framework_coverage(
        f"FRAMEWORKS_COVERED: CIA, STRIDE N/A: {reason}", ["CIA", "STRIDE"], approved_waivers=("STRIDE",)
    ).ok
    report = f"FRAMEWORKS_COVERED: CIA MITRE_ATTACK\nHigh | CIA | MITRE_ATTACK N/A: {reason}"
    assert not validate_framework_coverage(report, ["CIA", ATTACK], approved_waivers=(ATTACK,)).ok


@pytest.mark.parametrize("row", ["High | C | Spoofing", "High | CIA | S", "High | CIA | STRIDE-X"])
def test_exact_categories(row: str) -> None:
    assert not validate_framework_coverage("FRAMEWORKS_COVERED: CIA STRIDE\n" + row, ["CIA", "STRIDE"]).ok


@pytest.mark.parametrize("line", ["- High: issue <!-- note -->", "* Critical: <code>issue</code>"])
def test_inline_html_preserves_visible_finding(line: str) -> None:
    assert not validate_framework_coverage("FRAMEWORKS_COVERED: CIA\n" + line, ["CIA"]).ok


def test_tagged_bullet() -> None:
    report = "FRAMEWORKS_COVERED: CIA MITRE_ATTACK\n- **High** Dependency substitution | Integrity | T1195.002"
    assert validate_framework_coverage(report, ["CIA", ATTACK]).ok


@pytest.mark.parametrize("prefix", ["> ", "<details>\n", "<!--\n"])
def test_hidden_waiver(prefix: str) -> None:
    report = "FRAMEWORKS_COVERED: CIA\n" + prefix + "STRIDE N/A: only comments changed"
    assert not validate_framework_coverage(report, ["CIA", "STRIDE"], approved_waivers=("STRIDE",)).ok


@pytest.mark.parametrize("tag", ["blockquote", "pre", "code", "details"])
def test_single_line_html(tag: str) -> None:
    hidden = f"<{tag}>FRAMEWORKS_COVERED: CIA</{tag}>"
    assert not validate_framework_coverage(hidden, ["CIA"]).ok
    assert not validate_framework_coverage(hidden + "\nFRAMEWORKS_COVERED: CIA", ["CIA"]).ok


def test_named_finding_waiver_needs_reason() -> None:
    report = "FRAMEWORKS_COVERED: CIA MITRE_ATTACK\nCritical | CIA | MITRE_ATTACK N/A"
    assert not validate_framework_coverage(report, ["CIA", ATTACK], approved_waivers=(ATTACK,)).ok
    assert not validate_framework_coverage(report + " (no matching technique)", ["CIA", ATTACK]).ok
    assert validate_framework_coverage(
        report + " (no matching technique)", ["CIA", ATTACK], approved_waivers=(ATTACK,)
    ).ok


@pytest.mark.parametrize(
    "opener", ["<!--", "<details open>", "<PRE>", "<code>", "<blockquote>", "<details><pre></pre>"]
)
def test_unclosed_html_after_valid_coverage(opener: str) -> None:
    verdict = validate_framework_coverage(f"FRAMEWORKS_COVERED: CIA\n{opener}\nHigh | missing", ["CIA"])
    assert not verdict.ok
    assert "HTML" in verdict.errors[0]


@pytest.mark.parametrize("context", ["", " | ...", " | TODO", " | T1001", " <!-- Hidden finding -->", " | STRIDE-T"])
def test_bare_citations(context: str) -> None:
    report = f"FRAMEWORKS_COVERED: CIA MITRE_ATTACK\nHigh | Integrity | T1195.002{context}"
    assert not validate_framework_coverage(report, ["CIA", ATTACK]).ok


@pytest.mark.parametrize(
    "citation", ["T2345.789 Credential phishing", "Credential phishing (T0001)", "T1195.002 | Dependency substitution"]
)
def test_finding_context(citation: str) -> None:
    report = f"FRAMEWORKS_COVERED: CIA MITRE_ATTACK\nHigh | Integrity | {citation}"
    assert validate_framework_coverage(report, ["CIA", ATTACK]).ok


def test_waiver_cannot_describe_another_citation() -> None:
    report = "FRAMEWORKS_COVERED: CIA MITRE_ATLAS OWASP_LLM\nHigh | CIA | AML.T1234.567 | OWASP_LLM N/A: no model calls"
    assert not validate_framework_coverage(report, ["CIA", *AI], approved_waivers=("OWASP_LLM",)).ok
    assert not validate_framework_coverage(report + " | Model substitution", ["CIA", *AI]).ok
    assert validate_framework_coverage(
        report + " | Model substitution", ["CIA", *AI], approved_waivers=("OWASP_LLM",)
    ).ok


def test_finding_approval_is_scoped() -> None:
    report = "FRAMEWORKS_COVERED: CIA, STRIDE\n🔴 High | CIA | STRIDE N/A: read only documentation"
    required = ["CIA", "STRIDE"]
    assert not validate_framework_coverage(report, required).ok
    assert not validate_framework_coverage(report, required, approved_waivers=(ATTACK,)).ok
    assert validate_framework_coverage(report, required, approved_waivers={"STRIDE"}).ok
    assert not validate_framework_coverage(report + "\nLow | CIA", required, approved_waivers={"STRIDE"}).ok
    placeholder = report.replace("read only documentation", "reason was not provided")
    assert not validate_framework_coverage(placeholder, required, approved_waivers={"STRIDE"}).ok


@pytest.mark.parametrize(
    "line",
    [
        "- **Covered:** High priority",
        "NOT COVERED: Low priority",
        "### *Stop rule*: High threshold",
        "Stop rule: S1 (High)",
        "Stop rule: S1 | High: arbitrary code execution",
        "- Finding 1 - High: 0, missing CIA evidence",
        "COVERED: zero Low findings | High: missing",
        "NOT COVERED: High: 0.5",
        "- Finding 1 - High: missing",
        "- Finding 1 \u2014 High: missing",
        "Issue A (High): missing",
        "Finding 1: High risk",
        "1. [Issue] High - missing",
        "Stop rule: S1\n- Finding 1: High missing",
        "0 Critical, High: missing",
        "High: none, Low: missing",
        "0 Critical, 10 High findings",
        "High risk: missing",
        "H**igh** | missing",
        "H*igh*: missing",
        r"H\igh | missing",
        r"H\*igh\*: missing",
        "H&#105;gh | missing",
        "H&#x69;gh: missing",
        "H_igh_: missing",
        "H~~igh~~ | missing",
        "COVERED: zero Low findings | H**igh**: missing",
        "0 Critical, H**igh**: missing",
        "H**igh**: 0, missing CIA evidence",
        "Stop rule: H**igh**: missing",
        "risk_High: missing",
        "High confidence in the review",
        "[High] missing",
        "`High` risk: missing",
        "| 1 | `High` | missing |",
        "1. 🔴 **High** missing",
        "\uff28\uff49\uff47\uff48 risk: missing",
        "> quoted\n- 🔴 High: missing",
        "| ID | Severity | CIA |\n| --- | --- | --- |\n| 1 | 🔴 High | missing |",
        "| 1 | Risk (\uff2d\uff45\uff44\uff49\uff55\uff4d) | missing |",
        "| 1 | missing | [Low] |",
    ],
)
def test_visible_severity_requires_evidence(line: str) -> None:
    verdict = validate_framework_coverage("FRAMEWORKS_COVERED: CIA\n" + line, ["CIA"])
    assert not verdict.ok
    assert "Add CIA" in verdict.errors[0]


def test_rendering_preserves_framework_names_and_columns() -> None:
    report = (
        "FRAMEWORKS_COVERED: CIA, MITRE_ATTACK\n"
        "| Severity | CIA | MITRE_ATTACK | Title |\n"
        "| --- | --- | --- | --- |\n"
        "| High | Integrity | T1195.002 | Dependency substitution |"
    )
    assert validate_framework_coverage(report, ["CIA", ATTACK]).ok


@pytest.mark.parametrize(
    "context",
    [
        "notes",
        "general notes and comments",
        "Phishing",
        "Phishing phishing",
        "bad data",
        "MITRE_ATTACK | Information Disclosure",
        "Integrity STRIDE-T | T1195",
        "description not provided",
    ],
)
def test_insufficient_id_context(context: str) -> None:
    report = f"FRAMEWORKS_COVERED: CIA MITRE_ATTACK\nHigh | Integrity | T1195.002 | {context}"
    verdict = validate_framework_coverage(report, ["CIA", ATTACK])
    assert not verdict.ok
    assert "description" in verdict.errors[0]


@pytest.mark.parametrize(
    "path",
    [
        "infra/main.tf",
        "main.tf",
        "vars.tfvars",
        "config.hcl",
        "infra/config",
        "ops/terraform/file",
        "tofu/file",
        "k8s/file",
        "kubernetes/file",
        "helm/file",
        "ansible/file",
        "pulumi/file",
        "docker-compose.dev.yml",
        "compose.yaml",
        "ops/compose.yml",
    ],
)
def test_infrastructure(path: str) -> None:
    assert {"CIA", "STRIDE", ATTACK, CI} <= set(required_frameworks([path]))
