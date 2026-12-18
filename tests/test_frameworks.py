# SPDX-License-Identifier: Apache-2.0
"""The changed-path policy and the evidence contract are independent checks."""

import pytest

from safo.bounded import MAX_BYTES
from safo.frameworks import (
    FRAMEWORKS,
    FrameworkError,
    format_framework_prompt,
    required_frameworks,
    validate_framework_coverage,
)

AI = ("MITRE_ATLAS", "OWASP_LLM")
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
    assert required_frameworks(paths, enabled=["STRIDE", "CIA"]) == ("CIA", "STRIDE")
    assert required_frameworks(["src/util.py"]) == ("CIA",)


@pytest.mark.parametrize("bad", [[], ["STRIDE"], ["CIA", "other"], ["CIA", "CIA"], "CIA"])
def test_invalid_config(bad: list[str]) -> None:
    with pytest.raises(FrameworkError):
        format_framework_prompt(["src/tool.py"], enabled=bad)
    assert not validate_framework_coverage("FRAMEWORKS: CIA", bad).ok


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
        ("agent.py", "AML.T0010.001 | LLM01"),
        ("auth/api.py", "Spoofing | T1195.002 | API1:2023"),
        (".github/workflows/test.yml", "T1195.002 | CICD-SEC-4"),
        ("src/util.py", "Utility"),
        ("mcp.py", "STRIDE-T | T1195.002 | AML.T0010 | LLM10"),
    ],
)
def test_prompt_roundtrip(path: str, tags: str) -> None:
    required = required_frameworks([path])
    prompt = format_framework_prompt([path])
    assert prompt.splitlines()[0] == "FRAMEWORKS: " + ", ".join(required)
    assert path not in prompt
    report = prompt.splitlines()[0] + f"\n| High | Integrity | {tags} |"
    assert validate_framework_coverage(report, required).ok


@pytest.mark.parametrize(
    "declaration",
    [
        "FRAMEWORKS_COVERED: CIA, STRIDE N/A: read only documentation",
        "FRAMEWORKS: CIA\nSTRIDE: N/A: no boundary change",
        "FRAMEWORKS: CIA; STRIDE: N/A: checked diff",
    ],
)
def test_exclusions(declaration: str) -> None:
    assert validate_framework_coverage(declaration + "\nMedium | CIA", ["CIA", "STRIDE"]).ok


@pytest.mark.parametrize(
    "report",
    [
        "",
        "FRAMEWORKS: CIA N/A: reason",
        "FRAMEWORKS: CIA\nCIA: N/A: reason",
        "FRAMEWORKS: CIA, STRIDE N/A:   ",
        "FRAMEWORKS: CIA\nSTRIDE N/A: ...",
        "FRAMEWORKS: CIA, STRIDE\nSTRIDE N/A: reason",
        "FRAMEWORKS: CIA\nFRAMEWORKS: CIA",
        "FRAMEWORKS: CIA, UNKNOWN",
        "FRAMEWORKS: CIA\x00",
        "FRAMEWORKS: CIA\n" + "a" * MAX_BYTES,
        "> FRAMEWORKS: CIA",
        "    FRAMEWORKS: CIA",
        "<!--\nFRAMEWORKS: CIA\n-->",
        "```md\nFRAMEWORKS: CIA\n```",
        "~~~~\n~~~\nFRAMEWORKS: CIA\n~~~~",
        "FRAMEWORKS: CIA\n```\nHigh | missing",
    ],
)
def test_invalid_receipt(report: str) -> None:
    assert not validate_framework_coverage(report, ["CIA"]).ok


def test_fences_are_ignored() -> None:
    report = "~~~md\nFRAMEWORKS: UNKNOWN\nHigh | bad\n~~~~\nFRAMEWORKS_COVERED: CIA"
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
    report = f"FRAMEWORKS: CIA STRIDE\n| **Critical** | Integrity | {category} |"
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
    assert not validate_framework_coverage("FRAMEWORKS: CIA STRIDE\n" + row, ["CIA", "STRIDE"]).ok


def test_respect_columns() -> None:
    report = "FRAMEWORKS: CIA STRIDE\n|Severity|CIA|STRIDE|Title|\n|---|---|---|---|\n|High|CIA|bad|STRIDE-T|"
    assert not validate_framework_coverage(report, ["CIA", "STRIDE"]).ok


@pytest.mark.parametrize(
    "bad",
    [
        "T0000",
        "T1000",
        "T9999",
        "AML.T9999.999",
        "AML.T0000.999",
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
    verdict = validate_framework_coverage(f"FRAMEWORKS: CIA\nHigh | CIA | T1234 | {bad}", ["CIA"])
    assert not verdict.ok
    assert "malformed" in verdict.errors[0]


@pytest.mark.parametrize("web", ["API1", "A01:2025", "API9", "API10:2023", "A01", "A10:2021"])
def test_all_ids(web: str) -> None:
    report = "FRAMEWORKS_COVERED: " + ", ".join(FRAMEWORKS)
    report += f"\nLow | Availability | STRIDE-D | T1195.002, AML.T0010 LLM01 {web} CICD-SEC-4"
    assert validate_framework_coverage(report, FRAMEWORKS).ok


def test_missing_evidence_is_local_to_row_and_framework() -> None:
    report = "FRAMEWORKS: CIA MITRE_ATTACK\nLow | CIA | T1234\nHigh | Integrity | AML.T0010"
    verdict = validate_framework_coverage(report, ["CIA", ATTACK])
    assert verdict.errors == ("Line 3: Add a canonical MITRE_ATTACK ID or explain N/A",)
    assert validate_framework_coverage(report + " | MITRE_ATTACK N/A: no matching technique", ["CIA", ATTACK]).ok


def test_no_findings_still_needs_coverage() -> None:
    assert validate_framework_coverage("FRAMEWORKS: CIA", ["CIA", CI]).errors == (
        "Add OWASP_CICD to FRAMEWORKS_COVERED",
    )
    assert validate_framework_coverage("FRAMEWORKS: CIA OWASP_CICD\nNo findings.", ["CIA", CI]).ok


def test_named_id_column() -> None:
    report = "FRAMEWORKS: CIA MITRE_ATTACK\nSeverity | CIA | MITRE_ATTACK\n--- | --- | ---\nHigh | CIA | "
    assert not validate_framework_coverage(report + "N/A", ["CIA", ATTACK]).ok
    assert validate_framework_coverage(report + "N/A (no matching technique)", ["CIA", ATTACK]).ok
    assert not validate_framework_coverage(report + "AML.T0001", ["CIA", ATTACK]).ok


@pytest.mark.parametrize("tag", ["Confidentiality", "Integrity", "Availability", "CIA"])
def test_cia_tags(tag: str) -> None:
    assert validate_framework_coverage(f"FRAMEWORKS: CIA\nLow | {tag}", ["CIA"]).ok


@pytest.mark.parametrize("row", ["__High__ | invalid", "Critical | C/IA", "Medium | N/A", "Low | I/I"])
def test_invalid_cia(row: str) -> None:
    assert not validate_framework_coverage("FRAMEWORKS: CIA\n" + row, ["CIA"]).ok


def test_missing_id_and_unrelated_na() -> None:
    required = ["CIA", *AI]
    report = "FRAMEWORKS: CIA MITRE_ATLAS OWASP_LLM\nLow | CIA | AML.T0010 | "
    assert not validate_framework_coverage(report + "N/A", required).ok
    assert not validate_framework_coverage(report + "MITRE_ATTACK N/A: no matching technique", required).ok
    assert validate_framework_coverage(report + "OWASP_LLM N/A: no model calls", required).ok


@pytest.mark.parametrize("path", ["src/safo/frameworks.py", "src/safo/rbac.py"])
def test_policy_surfaces(path: str) -> None:
    assert {"CIA", "STRIDE", ATTACK} <= set(required_frameworks([path]))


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
    "line", ["No Critical or High findings", "open_findings: Critical=0, High=0", "High confidence in the review"]
)
def test_clean_summary(line: str) -> None:
    assert validate_framework_coverage("FRAMEWORKS_COVERED: CIA\n" + line, ["CIA"]).ok


@pytest.mark.parametrize(
    ("start", "end"),
    [
        ("> Reviewed evidence", ""),
        ("<blockquote>", "</blockquote>"),
        ("<!--", "-->"),
        ("<PRE class='example'>", "</pre>"),
        ("<code>", "</code>"),
        ("<details>\n<pre>", "</pre>\n</details>"),
    ],
)
def test_hidden_coverage(start: str, end: str) -> None:
    hidden = f"{start}\nFRAMEWORKS_COVERED: CIA\n{end}"
    assert not validate_framework_coverage(hidden, ["CIA"]).ok
    assert validate_framework_coverage(hidden + "\n\nFRAMEWORKS: CIA", ["CIA"]).ok


@pytest.mark.parametrize("separator", ["", "## Review", "---", "```\n```"])
def test_quote_terminator(separator: str) -> None:
    assert validate_framework_coverage(f"> evidence\n{separator}\nFRAMEWORKS: CIA", ["CIA"]).ok


@pytest.mark.parametrize("reason", ["x", "none", "tbd", "n/a", "todo", "unexplained", "two words", "todo todo todo"])
def test_invalid_reasons(reason: str) -> None:
    assert not validate_framework_coverage(f"FRAMEWORKS: CIA\nSTRIDE N/A: {reason}", ["CIA", "STRIDE"]).ok
    report = f"FRAMEWORKS: CIA MITRE_ATTACK\nHigh | CIA | MITRE_ATTACK N/A: {reason}"
    assert not validate_framework_coverage(report, ["CIA", ATTACK]).ok


@pytest.mark.parametrize("row", ["High | C | Spoofing", "High | CIA | S", "High | CIA | STRIDE-X"])
def test_exact_categories(row: str) -> None:
    assert not validate_framework_coverage("FRAMEWORKS: CIA STRIDE\n" + row, ["CIA", "STRIDE"]).ok


@pytest.mark.parametrize("line", ["- High: issue <!-- note -->", "* Critical: <code>issue</code>"])
def test_inline_html_preserves_visible_finding(line: str) -> None:
    assert not validate_framework_coverage("FRAMEWORKS: CIA\n" + line, ["CIA"]).ok


def test_tagged_bullet() -> None:
    report = "FRAMEWORKS: CIA MITRE_ATTACK\n- **High** issue | Integrity | T1195.002"
    assert validate_framework_coverage(report, ["CIA", ATTACK]).ok


@pytest.mark.parametrize("prefix", ["> evidence\n", "<details>\n", "<!--\n"])
def test_hidden_waiver(prefix: str) -> None:
    report = "FRAMEWORKS: CIA\n" + prefix + "STRIDE N/A: only comments changed"
    assert not validate_framework_coverage(report, ["CIA", "STRIDE"]).ok


@pytest.mark.parametrize("tag", ["blockquote", "pre", "code", "details"])
def test_single_line_html(tag: str) -> None:
    hidden = f"<{tag}>FRAMEWORKS_COVERED: CIA</{tag}>"
    assert not validate_framework_coverage(hidden, ["CIA"]).ok
    assert validate_framework_coverage(hidden + "\nFRAMEWORKS: CIA", ["CIA"]).ok


def test_named_finding_waiver_needs_reason() -> None:
    report = "FRAMEWORKS: CIA MITRE_ATTACK\nCritical | CIA | MITRE_ATTACK N/A"
    assert not validate_framework_coverage(report, ["CIA", ATTACK]).ok
    assert validate_framework_coverage(report + " (no matching technique)", ["CIA", ATTACK]).ok
