# SPDX-License-Identifier: Apache-2.0
"""Nothing private in anything public: docs/, examples/, README.md."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from privacy import EXCLUDED, ROOT, extra_patterns, findings, scanned_files


@pytest.mark.parametrize("path", scanned_files(), ids=lambda p: str(p.relative_to(ROOT)))
def test_a_public_file_names_no_host_machine_or_callsign(path: Path) -> None:
    hits = findings(path.read_text(encoding="utf-8"), path.relative_to(ROOT).as_posix())
    assert not hits, f"{path.relative_to(ROOT)}: " + "; ".join(hits)


def test_only_the_plans_and_specs_are_excluded() -> None:
    assert EXCLUDED == ("docs/superpowers/plans", "docs/superpowers/specs")


def test_the_scan_covers_the_docs_the_examples_and_the_readme() -> None:
    names = {str(p.relative_to(ROOT)) for p in scanned_files()}
    assert {"README.md", "agents.yaml", "examples/renegade-penguin.yaml", "examples/outcomes-2026-10.jsonl"} <= names


@pytest.mark.parametrize(
    "text,category",
    [
        ("the box at 192.168.1.20 and 10.0.0.5", "private IPv4 address"),
        ("NAS at storage-01.local", "hostname"),
        ("ssh build.lan", "hostname"),
        ("serial: ABC123XYZ9", "machine identifier"),
        ("asset tag # 0042A9", "machine identifier"),
        ("de K1ABC listening", "callsign-shaped token"),
        ("grid FN42", "Maidenhead grid square"),
        ("grid FN42ab", "Maidenhead grid square"),
        ("aa:bb:cc:dd:ee:ff", "MAC address"),
        ("/home/someone/src", "home-directory path"),
        ("see intranet.example.corp", "hostname"),
        ("the box at 172.20.4.9 and 169.254.1.1", "private IPv4 address"),
        ("reach it at 100.101.102.103 over the VPN", "carrier-grade NAT address (a VPN's)"),
        ("host mybox.tail1234.ts.net", "tailnet name"),
        ("through twingate or Tailscale", "tailnet name"),
        ("http://nas.home:11434", "hostname"),
        ("write to alice@corp.io", "e-mail address"),
        ("N0CALL@corp.io is not a placeholder address", "e-mail address"),
        ("19499446+someone@users.noreply.github.com", "e-mail address"),
        ("someone@notexample.com and someone@example.com.evil.io", "e-mail address"),
        ("a.b+tag@mail.subdomain.org", "e-mail address"),
        ("/Users/alice/projects", "home-directory path"),
        ("/home/Alice.B/src", "home-directory path"),
        ("C:\\Users\\alice\\Desktop", "home-directory path"),
        ("open file:///home/x", "file URL"),
        ("unit prod.corp.service and host.internal.socket", "hostname"),
        ("via db1.example.sock or box.lab.target", "hostname"),
        ("safo-broker.service.corp.net", "hostname"),
    ],
)
def test_the_patterns_catch_what_they_are_for(text: str, category: str) -> None:
    assert any(hit.startswith(category + ":") for hit in findings(text))


@pytest.mark.parametrize(
    "text",
    [
        "N0CALL and N0TST are the placeholders",
        "grid FN31pr",
        "https://github.com/ChiefGyk3D/scrum-around-and-find-out",
        "api.github.com:443 pypi.org:443 files.pythonhosted.org:443",
        "http://ollama.lan:11434 and http://ollama.lan:11435",
        "a zero-trust remote-access client",
        "agents.local.yaml and ~/.config/safo/agents.local.yaml",
        "board.yaml, action.yml, requirements.txt, P2 later, S (hours), M (a day)",
        "Python 3.11, the W3C, PyYAML 6.0.3 and scripts/apply-baseline.sh",
        "mail someone@example.com, someone@example.org or N0CALL@example.com",
        "pin actions/checkout@v4.1.0 and the tag repo@v0.2.0 or pkg@1.2.3",
        "the @ChiefGyk3D handle and a @team mention, and user@host without a dot",
        "the home directory is ~/.config/safo and /home/ alone, or /Users/ alone",
        "the file path C:\\ alone and a URL like https://github.com/x/y",
    ],
)
def test_ordinary_text_passes(text: str) -> None:
    assert findings(text) == []


def test_private_terms_come_from_a_file_outside_the_repository(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    extra = tmp_path / "private.txt"
    extra.write_text("# one regex per line\nacme-secret-corp\n")
    monkeypatch.setenv("SAFO_PRIVACY_EXTRA_FILE", str(extra))
    assert findings("worked at acme-secret-corp once") == ["private term 1: line 1"]
    assert findings("nothing here") == []


@pytest.mark.parametrize(
    "text,category",
    [
        ("https://private.example.xyz/path", "hostname"),
        ("HTTPS://PRIVATE.EXAMPLE.XYZ/path", "hostname"),
        ("fd00::1", "private IPv6 address"),
        ("http://singleprivate/path", "hostname"),
    ],
)
def test_domain_and_ipv6_bypasses_are_detected(text: str, category: str) -> None:
    assert any(hit.startswith(category + ":") for hit in findings(text))


def test_failure_diagnostics_never_repeat_private_terms(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import traceback

    extra = tmp_path / "private.txt"
    extra.write_text("sentinel-private-term\n")
    monkeypatch.setenv("SAFO_PRIVACY_EXTRA_FILE", str(extra))
    hits = findings("sentinel-private-term")
    assert hits
    try:
        assert not hits, "public.md: " + "; ".join(hits)
    except AssertionError as err:
        diagnostic = "".join(traceback.format_exception_only(err))
    assert "sentinel-private-term" not in diagnostic


@pytest.mark.parametrize(
    "text,category",
    [
        ("192.168.0.1", "private IPv4 address"),
        ("172.16.0.1", "private IPv4 address"),
        ("100.64.1.1", "carrier-grade NAT address (a VPN's)"),
        ("100.100.200.30", "carrier-grade NAT address (a VPN's)"),
        ("my-device.tailscale.net", "tailnet name"),
        ("N1ABC", "callsign-shaped token"),
        ("internal.server.local", "hostname"),
    ],
)
def test_more_private_shapes_are_caught(text: str, category: str) -> None:
    assert any(hit.startswith(category + ":") for hit in findings(text))


def test_the_grid_square_placeholder_alone_passes() -> None:
    assert findings("FN31pr") == []


def test_a_terms_file_inside_the_repository_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    inside = ROOT / "privacy-terms.txt"
    monkeypatch.setenv("SAFO_PRIVACY_EXTRA_FILE", str(inside))
    with pytest.raises(RuntimeError, match="outside"):
        extra_patterns()


def hostname_hits(text: str, name: str) -> list[str]:
    return [h for h in findings(text, name) if h.startswith("hostname:")]


def test_the_broker_names_pass_only_in_the_two_broker_documents() -> None:
    from privacy import BROKER_DOC_NAMES, BROKER_DOCS

    assert BROKER_DOCS == ("docs/gemini-broker.md", "docs/gemini-broker-threat-model.md")
    assert BROKER_DOC_NAMES, "something is allowed"
    for doc in BROKER_DOCS:
        for token in BROKER_DOC_NAMES:
            assert not hostname_hits(f"enable {token} now", doc), (doc, token)
            # the guard bites: the same text anywhere else is a hostname finding
            for other in ("docs/home.md", "README.md", "docs/gemini-broker.md.bak", "docs/x/gemini-broker.md", ""):
                assert hostname_hits(f"enable {token} now", other), (other, token)


@pytest.mark.parametrize(
    "text",
    [
        "connect to network-online.target",
        "connect to safo.broker",
        "restart safo-broker.service on the box",
        "ssh to sockets.target",
    ],
)
def test_a_broker_name_in_an_unrelated_document_is_still_flagged(text: str) -> None:
    assert hostname_hits(text, "docs/usage.md")
    assert hostname_hits(text, "")


@pytest.mark.parametrize(
    "text",
    ["enable other-broker.service now", "enable safo-broker.services now", "use safo-broker.service.corp.net"],
)
def test_a_look_alike_is_flagged_even_in_a_broker_document(text: str) -> None:
    assert hostname_hits(text, "docs/gemini-broker.md")


# The plans embed this test's own fixtures, so the full scan skips them; the one class that must never appear there
# is a real home-directory path. Only placeholder account names may follow /home/ or /Users/.
PLAN_PLACEHOLDER_HOMES = {"user", "someone"}
PLAN_HOME_PATH = re.compile(
    r"(?:/(?:home|Users)/|(?<![\w/~])~)([A-Za-z][A-Za-z0-9._-]*)(?=[/\s\"')\]]|$)", re.MULTILINE
)


def plan_home_findings(text: str) -> list[int]:
    return [
        text.count("\n", 0, m.start()) + 1
        for m in PLAN_HOME_PATH.finditer(text)
        if m.group(1) not in PLAN_PLACEHOLDER_HOMES
    ]


def test_the_plans_name_no_real_home_directory() -> None:
    plans = sorted((ROOT / "docs/superpowers/plans").glob("*.md"))
    assert plans, "the plans directory must be collected"
    for plan in plans:
        hits = plan_home_findings(plan.read_text(encoding="utf-8"))
        assert not hits, f"{plan.relative_to(ROOT)}: home-directory path on lines {hits}"


def test_the_plan_home_guard_bites() -> None:
    assert plan_home_findings("cd /home/realname/src\n") == [1]
    assert plan_home_findings("ok /home/user/src and /home/someone/src") == []


def test_the_plan_home_guard_catches_every_path_ending() -> None:
    for text in (
        "cd /home/realname",
        "cd /home/realname ",
        'cd "/home/realname"',
        "(/Users/realname)",
        "x /Users/realname\ny",
        "ls ~realname/src",
        "ls ~realname",
    ):
        assert plan_home_findings(text), text
    for text in ("cd /home/user", 'cd "/home/someone"', "~/.config and ~user/x", "/home/user/src"):
        assert plan_home_findings(text) == [], text


def test_recovery_vendor_url_is_allowed_only_on_its_page() -> None:
    url = "https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-apps-fido.html"
    assert findings(url, "docs/key-approval-recovery.md") == []
    assert findings(url, "docs/other.md")


def test_the_exemption_file_names_pass_only_in_the_exemptions_document() -> None:
    from privacy import EXEMPTION_DOC_NAMES, EXEMPTION_DOCS

    assert EXEMPTION_DOCS == ("docs/exemptions.md",)
    assert EXEMPTION_DOC_NAMES, "something is allowed"
    for doc in EXEMPTION_DOCS:
        for token in EXEMPTION_DOC_NAMES:
            assert not hostname_hits(f"deny {token} now", doc), (doc, token)
            # the guard bites: the same text anywhere else is a hostname finding
            for other in ("docs/home.md", "README.md", "docs/exemptions.md.bak", "docs/x/exemptions.md", ""):
                assert hostname_hits(f"deny {token} now", other), (other, token)


def test_ip68_passes_only_in_the_hardware_keys_document() -> None:
    from privacy import HARDWARE_KEY_DOCS, HARDWARE_KEY_GRIDS

    assert HARDWARE_KEY_DOCS == ("docs/hardware-keys.md",)
    assert "IP68" in HARDWARE_KEY_GRIDS
    assert len(HARDWARE_KEY_GRIDS) == 1
    for doc in HARDWARE_KEY_DOCS:
        for token in HARDWARE_KEY_GRIDS:
            assert findings(f"{token} water and dust protection", doc) == [], (doc, token)
            # the guard bites: the same token anywhere else is still a Maidenhead grid square finding
            for other in ("docs/home.md", "README.md", "docs/hardware-keys.md.bak", "docs/x/hardware-keys.md", ""):
                hits = findings(f"{token} water and dust protection", other)
                assert any(h.startswith("Maidenhead grid square:") for h in hits), (other, token, hits)
