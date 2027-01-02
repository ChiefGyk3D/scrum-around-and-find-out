# SPDX-License-Identifier: Apache-2.0
"""Unit and CLI tests for pre-lease cost, stacked commitment, and balance headroom checks."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest

from safo import cli, openrouter_config
from safo.approvalbroker import client, lease_cli, lease_preflight, leases
from safo.approvalbroker.leases import LeaseError, LeaseStore
from test_approval_leases import GRANT, FakeSigner, Terminal, approve
from test_key_ux import mapped_system_owners as mapped_system_owners

KIMI_SCOPE = "kimi-api-overflow"
SUBQ_SCOPE = "subq-api-overflow"
ISSUE = "acme/demo#12"
NOW = 1_800_000_000


def _write_0600(path: Path, data: dict[str, Any] | bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    raw = data if isinstance(data, bytes) else (json.dumps(data, indent=2) + "\n").encode("utf-8")
    path.write_bytes(raw)
    path.chmod(0o600)
    return path


def _balance_cache(
    tmp_path: Path,
    *,
    available: float = 25.0,
    captured_at: int = NOW - 60,
    currency: str = "USD",
    provider: str = "moonshot",
) -> Path:
    path = tmp_path / ".cache" / "safo" / "api-balance.json"
    return _write_0600(
        path,
        {
            "accounts": [
                {
                    "provider": provider,
                    "currency": currency,
                    "available": available,
                    "cash": available,
                    "voucher": 0.0,
                    "captured_at": captured_at,
                }
            ]
        },
    )


def _lease_record(
    scope: str,
    *,
    cap: int = 1_000_000,
    spent: int = 250_000,
    expires_at: int = NOW + 3600,
    revoked_at: int | None = None,
) -> dict[str, Any]:
    return {
        "lease_id": "a" * 32,
        "scope": [scope],
        "issues": [ISSUE],
        "created_at": NOW - 600,
        "expires_at": expires_at,
        "revoked_at": revoked_at,
        "budget_usd_cap": cap,
        "budget_usd_spent": spent,
        "max_calls": 10,
        "calls_used": 1,
    }


def test_kimi_default_floor_and_fresh_balance(tmp_path: Path) -> None:
    cache = _balance_cache(tmp_path, available=25.0, captured_at=NOW - 120)
    report = lease_preflight.build_preflight_report(
        scopes=[KIMI_SCOPE],
        ttl="4h",
        budget_usd="2.00",
        max_calls=40,
        active_leases=[],
        config_dir=tmp_path / ".config" / "safo",
        balance_cache_path=cache,
        now=NOW,
    )
    assert report.ttl_seconds == 14_400
    assert report.budget_microusd == 2_000_000
    assert report.hourly_ceiling_usd == pytest.approx(0.50)
    assert report.warnings == ()
    assert len(report.scopes) == 1
    item = report.scopes[0]
    assert item.model == "kimi-k3.2-flash"
    assert item.rate_source == "kimi-k3.2-flash (default verified floor)"
    assert item.typical_call_microusd == 5_400
    assert item.worst_case_call_microusd == 24_576
    assert item.typical_calls_supported == 370
    assert item.effective_worst_case_microusd == 40 * 24_576
    assert item.total_committed_microusd == 2_000_000
    assert item.projected_balance_usd == pytest.approx(23.0)
    assert item.warnings == ()
    rendered = "\n".join(lease_preflight.format_preflight_report(report))
    assert "(default verified floor)" in rendered
    assert "default-max(65536/4096)" in rendered
    assert "hard cap=--budget-usd" in rendered
    assert "available=$25.000000" in rendered
    assert "projected post-commitment=$23.000000" in rendered
    assert "WARNING:" not in rendered


def test_kimi_custom_0600_config_and_untrusted_config_fallback(tmp_path: Path) -> None:
    cfg_dir = tmp_path / ".config" / "safo"
    kimi_cfg = _write_0600(
        cfg_dir / "kimi.json",
        {
            "model": "kimi-k3.1-pro",
            "prices": {"kimi-k3.1-pro": {"input": 2_000_000, "output": 10_000_000}},
        },
    )
    cache = _balance_cache(tmp_path, available=50.0)
    report = lease_preflight.build_preflight_report(
        scopes=[KIMI_SCOPE],
        ttl="2h",
        budget_usd="5.00",
        max_calls=10,
        config_dir=cfg_dir,
        balance_cache_path=cache,
        now=NOW,
    )
    item = report.scopes[0]
    assert item.model == "kimi-k3.1-pro"
    assert item.rate_source == "kimi-k3.1-pro (kimi.json)"
    assert item.typical_call_microusd == 40_000
    assert item.warnings == ()

    # Mode 0644 must be rejected with warning and fallback to verified floor.
    kimi_cfg.chmod(0o644)
    fallback = lease_preflight.build_preflight_report(
        scopes=[KIMI_SCOPE],
        ttl="2h",
        budget_usd="5.00",
        max_calls=10,
        config_dir=cfg_dir,
        balance_cache_path=cache,
        now=NOW,
    )
    fb_item = fallback.scopes[0]
    assert fb_item.model == "kimi-k3.2-flash"
    assert any("WARNING: kimi.json untrusted or unreadable" in w for w in fb_item.warnings)

    # Tampered rates below verified floor must be rejected.
    _write_0600(
        kimi_cfg,
        {
            "model": "kimi-k3.2-flash",
            "prices": {"kimi-k3.2-flash": {"input": 1, "output": 1}},
        },
    )
    tampered = lease_preflight.build_preflight_report(
        scopes=[KIMI_SCOPE],
        ttl="2h",
        budget_usd="5.00",
        max_calls=10,
        config_dir=cfg_dir,
        balance_cache_path=cache,
        now=NOW,
    )
    assert any("below verified floor" in w for w in tampered.scopes[0].warnings)
    assert tampered.scopes[0].input_rate_microusd == 300_000

    # Unverified model in kimi.json must be rejected with warning and fallback to verified default.
    _write_0600(
        kimi_cfg,
        {
            "model": "kimi-unverified-experimental",
            "prices": {"kimi-unverified-experimental": {"input": 500_000, "output": 2_000_000}},
        },
    )
    unverified = lease_preflight.build_preflight_report(
        scopes=[KIMI_SCOPE],
        ttl="2h",
        budget_usd="5.00",
        max_calls=10,
        config_dir=cfg_dir,
        balance_cache_path=cache,
        now=NOW,
    )
    assert unverified.scopes[0].model == "kimi-k3.2-flash"
    assert unverified.scopes[0].input_rate_microusd == 300_000
    assert any("uses unverified model" in w for w in unverified.scopes[0].warnings)


def test_kimi_balance_warnings_thresholds(tmp_path: Path) -> None:
    # Over-budget warning (total_committed > available)
    cache_over = _balance_cache(tmp_path, available=1.50)
    over = lease_preflight.build_preflight_report(
        scopes=[KIMI_SCOPE],
        ttl="2h",
        budget_usd="2.00",
        max_calls=10,
        balance_cache_path=cache_over,
        now=NOW,
    )
    assert any("will exhaust credits!" in w for w in over.scopes[0].warnings)

    # Critical low balance (< $1.00)
    cache_crit = _balance_cache(tmp_path, available=2.75)
    crit = lease_preflight.build_preflight_report(
        scopes=[KIMI_SCOPE],
        ttl="2h",
        budget_usd="2.00",
        max_calls=10,
        balance_cache_path=cache_crit,
        now=NOW,
    )
    assert any("critically low (< $1.00)" in w for w in crit.scopes[0].warnings)

    # Low balance (< $5.00)
    cache_low = _balance_cache(tmp_path, available=6.50)
    low = lease_preflight.build_preflight_report(
        scopes=[KIMI_SCOPE],
        ttl="2h",
        budget_usd="2.00",
        max_calls=10,
        balance_cache_path=cache_low,
        now=NOW,
    )
    assert any("is low (< $5.00)" in w for w in low.scopes[0].warnings)

    # Stale cache (> 1800s)
    cache_stale = _balance_cache(tmp_path, available=20.0, captured_at=NOW - 1801)
    stale = lease_preflight.build_preflight_report(
        scopes=[KIMI_SCOPE],
        ttl="2h",
        budget_usd="2.00",
        max_calls=10,
        balance_cache_path=cache_stale,
        now=NOW,
    )
    assert any("is stale (1801s old > 1800s)" in w for w in stale.scopes[0].warnings)


@pytest.mark.parametrize(
    "case", ["missing", "corrupt", "duplicate", "symlink", "mode0644", "oversized", "overflow_int"]
)
def test_balance_cache_hostile_inputs(tmp_path: Path, case: str) -> None:
    cache = tmp_path / ".cache" / "safo" / "api-balance.json"
    secret_marker = "TOP_SECRET_SENTINEL_VALUE_999"
    if case == "corrupt":
        _write_0600(cache, f"{{not-json {secret_marker}".encode())
    elif case == "duplicate":
        _write_0600(cache, f'{{"accounts": [], "accounts": ["{secret_marker}"]}}'.encode())
    elif case == "symlink":
        target = _write_0600(tmp_path / "target.json", {"accounts": []})
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.parent.chmod(0o700)
        cache.symlink_to(target)
    elif case == "mode0644":
        _write_0600(cache, {"accounts": []})
        cache.chmod(0o644)
    elif case == "oversized":
        _write_0600(cache, b" " * (lease_preflight.MAX_CACHE_BYTES + 10))
    elif case == "overflow_int":
        huge = "9" * 320
        _write_0600(
            cache,
            f'{{"accounts":[{{"provider":"moonshot","currency":"USD","available":{huge},"captured_at":{NOW}}}]}}'.encode(),
        )

    report = lease_preflight.build_preflight_report(
        scopes=[KIMI_SCOPE],
        ttl="1h",
        budget_usd="1.00",
        max_calls=5,
        balance_cache_path=cache,
        now=NOW,
    )
    rendered = "\n".join(lease_preflight.format_preflight_report(report))
    assert report.scopes[0].balance is None
    assert "WARNING:" in rendered
    assert secret_marker not in rendered


def test_stacked_active_leases_math(tmp_path: Path) -> None:
    cache = _balance_cache(tmp_path, available=3.00)
    active = [
        _lease_record(KIMI_SCOPE, cap=2_000_000, spent=500_000, expires_at=NOW + 1800),  # +1.50
        _lease_record(KIMI_SCOPE, cap=1_000_000, spent=200_000, expires_at=NOW + 3600),  # +0.80
        _lease_record(KIMI_SCOPE, cap=5_000_000, spent=0, expires_at=NOW + 3600, revoked_at=NOW - 10),  # ignored
        _lease_record(KIMI_SCOPE, cap=5_000_000, spent=0, expires_at=NOW - 1),  # ignored (expired)
        _lease_record("branch-push", cap=5_000_000, spent=0, expires_at=NOW + 3600),  # ignored (other scope)
    ]
    report = lease_preflight.build_preflight_report(
        scopes=[KIMI_SCOPE],
        ttl="2h",
        budget_usd="1.00",
        max_calls=10,
        active_leases=active,
        balance_cache_path=cache,
        now=NOW,
    )
    item = report.scopes[0]
    assert item.active_lease_count == 2
    assert item.existing_committed_microusd == 2_300_000
    assert item.total_committed_microusd == 3_300_000
    # 3.30 > 3.00 available -> must trigger over-budget warning!
    assert any("will exhaust credits!" in w for w in item.warnings)


def test_subq_scope_math_and_console_note(tmp_path: Path) -> None:
    active = [_lease_record(SUBQ_SCOPE, cap=1_500_000, spent=500_000, expires_at=NOW + 7200)]
    report = lease_preflight.build_preflight_report(
        scopes=[SUBQ_SCOPE],
        ttl="8h",
        budget_usd="2.00",
        max_calls=50,
        active_leases=active,
        config_dir=tmp_path / ".config" / "safo",
        now=NOW,
    )
    item = report.scopes[0]
    assert item.model == "subq-savant-1.5"
    assert item.rate_source == "subq-savant-1.5 (default verified floor)"
    assert item.typical_call_microusd == 2_000
    assert item.worst_case_call_microusd == 8_602
    assert item.typical_calls_supported == 1_000
    assert item.effective_worst_case_microusd == 50 * 8_602
    assert item.active_lease_count == 1
    assert item.existing_committed_microusd == 1_000_000
    assert item.total_committed_microusd == 3_000_000
    assert item.balance is None
    if leases.is_allowed_lease_scope(SUBQ_SCOPE):
        assert item.warnings == ()
    else:
        assert any("not enabled in broker ALLOWED_LEASE_SCOPES" in w for w in item.warnings)
    rendered = "\n".join(lease_preflight.format_preflight_report(report))
    assert "console.subq.ai" in rendered
    assert "no public balance API" in rendered


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("lease_id", 123),
        ("lease_id", "a" * 31),
        ("lease_id", "g" * 32),
        ("scope", KIMI_SCOPE),
        ("scope", [KIMI_SCOPE, None]),
        ("issues", ISSUE),
        ("issues", [ISSUE, 1]),
        ("calls_used", True),
        ("max_calls", "2"),
        ("budget_usd_spent", False),
        ("budget_usd_cap", 1.5),
        ("expires_at", None),
        ("revoked_at", False),
    ],
)
def test_invalid_lease_field(field: str, value: object) -> None:
    record = _lease_record(KIMI_SCOPE)
    record[field] = value
    with pytest.raises(LeaseError, match="invalid lease record"):
        lease_cli._validate_record(record)
    del record[field]
    with pytest.raises(LeaseError, match="invalid lease record"):
        lease_cli._validate_record(record)


@pytest.mark.parametrize("response", [LeaseError("offline"), {}, [{}], [None], [{"revoked_at": NOW}]])
def test_grant_requires_valid_list_except_estimate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, response: object
) -> None:
    signer = Mock()
    request = Mock(side_effect=[response, response])
    monkeypatch.setattr("safo.approvalbroker.lease_signer.HardwareSigner", signer)
    monkeypatch.setattr("safo.modes.budgets.account_home", lambda: tmp_path)
    monkeypatch.setattr(client, "lease_request", request)
    assert "Grant lease" not in approve(tmp_path, *GRANT, expected=2)
    assert "WARNING: active leases unavailable" in approve(tmp_path, *GRANT, "--estimate")
    signer.assert_not_called()
    assert [call.args for call in request.call_args_list] == [("lease_list",), ("lease_list",)]


@pytest.mark.parametrize("args", [["list"], ["revoke"], ["revoke", "--all"]])
@pytest.mark.parametrize("invalid", [{}, {"revoked_at": NOW}])
def test_validate_all_before_display_or_revoke(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, args: list[str], invalid: dict[str, int]
) -> None:
    records = [_lease_record(KIMI_SCOPE), invalid]
    request = Mock(return_value=records)
    monkeypatch.setattr(client, "lease_request", request)
    assert approve(tmp_path, *args, expected=2) == ""
    request.assert_called_once_with("lease_list")


@pytest.mark.parametrize("command", ["verify", "revoke"])
def test_invalid_single_result(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str) -> None:
    monkeypatch.setattr(client, "lease_request", Mock(return_value={}))
    options = ["--scope", KIMI_SCOPE, "--issue", ISSUE] if command == "verify" else []
    assert approve(tmp_path, command, "a" * 32, *options, expected=2) == ""


def test_summary_escapes_controls_without_altering_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    record = _lease_record("scope\x00\x1b[2J\r\n\x7f")
    record["issues"] = ["issue\x80\x9b2J\x9f"]
    monkeypatch.setattr(client, "lease_request", Mock(return_value=[record]))
    summary = lease_cli._summary(record)
    assert r"scope\x00\x1b[2J\x0d\x0a\x7f" in summary
    assert r"issue\x80\x9b2J\x9f" in summary
    assert approve(tmp_path, "list") == summary + "\n"
    assert json.loads(approve(tmp_path, "list", "--json")) == [record]


def test_cli_estimate_non_interactive_zero_hardware_touch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _balance_cache(tmp_path, available=20.0, captured_at=int(os.path.getmtime(tmp_path)))

    def fail_signer() -> Any:
        raise AssertionError("HardwareSigner must not be invoked during --estimate")

    def fail_lease_request(action: str, **kwargs: Any) -> Any:
        assert action == "lease_list"
        raise LeaseError("broker offline")

    monkeypatch.setattr("safo.approvalbroker.lease_signer.HardwareSigner", fail_signer)
    monkeypatch.setattr("safo.modes.budgets.account_home", lambda: tmp_path)
    monkeypatch.setattr(client, "lease_request", fail_lease_request)

    out, err = io.StringIO(), io.StringIO()
    code = cli.main(
        [
            "approve",
            "grant",
            "--estimate",
            "--non-interactive",
            "--scope",
            KIMI_SCOPE,
            "--scope",
            SUBQ_SCOPE,
            "--issues",
            ISSUE,
            "--ttl",
            "4h",
            "--budget-usd",
            "2.00",
            "--max-calls",
            "40",
        ],
        env={"HOME": str(tmp_path)},
        stdin=io.StringIO(),
        out=out,
        err=err,
    )
    assert code == 0, err.getvalue()
    text = out.getvalue()
    assert "Lease preflight summary:" in text
    assert "WARNING: active leases unavailable" in text
    assert "kimi-k3.2-flash (default verified floor)" in text
    assert "subq-savant-1.5 (default verified floor)" in text
    assert "console.subq.ai" in text


def test_cli_estimate_rejected_on_non_grant_commands(tmp_path: Path) -> None:
    for args in (
        ["approve", "list", "--estimate"],
        ["approve", "revoke", "a" * 32, "--estimate"],
        ["approve", "verify", "a" * 32, "--scope", KIMI_SCOPE, "--issue", ISSUE, "--estimate"],
    ):
        out, err = Terminal(), io.StringIO()
        code = cli.main(args, env={"HOME": str(tmp_path)}, stdin=Terminal(), out=out, err=err)
        assert code == 2


def test_cli_real_grant_prints_preflight_before_signed_grant(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _balance_cache(tmp_path, available=1.00, captured_at=int(os.path.getmtime(tmp_path)))
    seen_before_sign: list[str] = []
    flushed_before_sign: list[bool] = []

    class TrackingTerminal(Terminal):
        def __init__(self) -> None:
            super().__init__()
            self.flush_count = 0

        def flush(self) -> None:
            self.flush_count += 1
            super().flush()

    out = TrackingTerminal()
    err = io.StringIO()
    real_signed_grant = leases.signed_grant

    def spy_signed_grant(*args: Any, **kwargs: Any) -> dict[str, Any]:
        seen_before_sign.append(out.getvalue())
        flushed_before_sign.append(out.flush_count > 0)
        return real_signed_grant(*args, **kwargs)

    def fake_lease_request(action: str, **kwargs: Any) -> Any:
        if action == "lease_list":
            return []
        if action == "lease_grant":
            return kwargs["record"]
        raise AssertionError(f"unexpected action {action}")

    monkeypatch.setattr("safo.approvalbroker.lease_signer.HardwareSigner", lambda **kwargs: FakeSigner())
    monkeypatch.setattr("safo.modes.budgets.account_home", lambda: tmp_path)
    monkeypatch.setattr(leases, "signed_grant", spy_signed_grant)
    monkeypatch.setattr(client, "lease_request", fake_lease_request)

    code = cli.main(
        [
            "approve",
            "grant",
            "--scope",
            KIMI_SCOPE,
            "--issues",
            ISSUE,
            "--ttl",
            "4h",
            "--budget-usd",
            "2.00",
            "--max-calls",
            "20",
        ],
        env={"HOME": str(tmp_path)},
        stdin=Terminal(),
        out=out,
        err=err,
    )
    assert code == 0, err.getvalue()
    assert len(seen_before_sign) == 1
    assert flushed_before_sign == [True]
    assert "Lease preflight summary:" in seen_before_sign[0]
    assert "will exhaust credits!" in seen_before_sign[0]
    assert "Lease active." in err.getvalue() and "safo approve revoke" in err.getvalue()
    assert "revoked_at=None" in out.getvalue().splitlines()[-1]


def test_xdg_cache_home_handling(tmp_path: Path) -> None:
    xdg = tmp_path / "custom-cache"
    assert lease_preflight.default_balance_cache_path(tmp_path, {"XDG_CACHE_HOME": str(xdg)}) == (
        xdg / "safo" / "api-balance.json"
    )
    # Relative or traversal XDG_CACHE_HOME falls back to home/.cache
    assert lease_preflight.default_balance_cache_path(tmp_path, {"XDG_CACHE_HOME": "relative/cache"}) == (
        tmp_path / ".cache" / "safo" / "api-balance.json"
    )
    assert lease_preflight.default_balance_cache_path(tmp_path, {"XDG_CACHE_HOME": "/tmp/../etc"}) == (
        tmp_path / ".cache" / "safo" / "api-balance.json"
    )


@pytest.mark.parametrize(("ttl", "expected_seconds"), [("2h", 7200), ("4h", 14400), ("8h", 28800), ("12h", 43200)])
def test_multi_hour_ttl_roundtrip(tmp_path: Path, ttl: str, expected_seconds: int) -> None:
    store = LeaseStore(tmp_path / "leases", FakeSigner(), allow_same_uid_for_tests=True)
    report = lease_preflight.build_preflight_report(
        scopes=[KIMI_SCOPE],
        ttl=ttl,
        budget_usd="2.00",
        max_calls=10,
        now=NOW,
    )
    assert report.ttl_seconds == expected_seconds
    record = store.grant(KIMI_SCOPE, [ISSUE], ttl, "2.00", 10)
    ident = str(record["lease_id"])
    assert record["expires_at"] - record["created_at"] == expected_seconds
    verified = store.verify(ident, KIMI_SCOPE, ISSUE, "0.10")
    assert verified["lease_id"] == ident
    assert len(store.list()) == 1
    revoked = store.revoke(ident)
    assert revoked["revoked_at"] is not None


def test_ttl_over_12h_policy_cap_rejected() -> None:
    with pytest.raises(LeaseError, match="TTL outside policy"):
        lease_preflight.build_preflight_report(
            scopes=[KIMI_SCOPE],
            ttl="13h",
            budget_usd="1.00",
            max_calls=5,
            now=NOW,
        )


def test_non_usd_currency_skips_usd_threshold_comparison(tmp_path: Path) -> None:
    cache = _balance_cache(tmp_path, available=50.0, currency="CNY")
    report = lease_preflight.build_preflight_report(
        scopes=[KIMI_SCOPE],
        ttl="2h",
        budget_usd="2.00",
        max_calls=10,
        balance_cache_path=cache,
        now=NOW,
    )
    item = report.scopes[0]
    assert item.balance is not None and item.balance.currency == "CNY"
    assert item.projected_balance_usd is None
    assert any("skipping USD headroom thresholds" in w for w in item.warnings)
    rendered = "\n".join(lease_preflight.format_preflight_report(report))
    assert "available=50.000000 CNY" in rendered
    assert "available=$50.000000" not in rendered


def test_xdg_cache_falls_back_to_home_cache_when_absent(tmp_path: Path) -> None:
    home_cache = _balance_cache(tmp_path, available=15.0)
    xdg_missing = tmp_path / "xdg-cache" / "safo" / "api-balance.json"
    report = lease_preflight.build_preflight_report(
        scopes=[KIMI_SCOPE],
        ttl="2h",
        budget_usd="2.00",
        max_calls=10,
        balance_cache_path=xdg_missing,
        fallback_balance_cache_path=home_cache,
        now=NOW,
    )
    assert report.scopes[0].balance is not None
    assert report.scopes[0].projected_balance_usd == pytest.approx(13.0)
    assert report.scopes[0].warnings == ()


def test_malformed_provider_entry_does_not_shadow_valid_moonshot(tmp_path: Path) -> None:
    cache = _write_0600(
        tmp_path / ".cache" / "safo" / "api-balance.json",
        {
            "accounts": [
                {"provider": 12345, "currency": "USD", "available": 0.0, "captured_at": NOW},
                {"provider": "moonshot", "currency": "USD", "available": 20.0, "captured_at": NOW - 30},
            ]
        },
    )
    report = lease_preflight.build_preflight_report(
        scopes=[KIMI_SCOPE],
        ttl="2h",
        budget_usd="2.00",
        max_calls=10,
        balance_cache_path=cache,
        now=NOW,
    )
    assert report.scopes[0].balance is not None
    assert report.scopes[0].projected_balance_usd == pytest.approx(18.0)
    assert report.scopes[0].warnings == ()


def test_subq_savant_1_4_verified_floor_accepted(tmp_path: Path) -> None:
    cfg_dir = tmp_path / ".config" / "safo"
    _write_0600(
        cfg_dir / "subq.json",
        {
            "model": "subq-savant-1.4",
            "prices": {"subq-savant-1.4": {"input": 100_000, "output": 500_000}},
        },
    )
    report = lease_preflight.build_preflight_report(
        scopes=[SUBQ_SCOPE],
        ttl="4h",
        budget_usd="2.00",
        max_calls=20,
        config_dir=cfg_dir,
        now=NOW,
    )
    assert report.scopes[0].model == "subq-savant-1.4"
    assert report.scopes[0].rate_source == "subq-savant-1.4 (subq.json)"


def _openrouter_item(tmp_path: Path, cache: Path | None = None) -> lease_preflight.ScopePreflight:
    scope = "openrouter-api-overflow"
    return lease_preflight.build_preflight_report(
        scopes=[scope],
        ttl="1h",
        budget_usd="1",
        max_calls=2,
        active_leases=[_lease_record(scope), _lease_record(KIMI_SCOPE)],
        config_dir=tmp_path,
        balance_cache_path=cache,
        now=NOW,
    ).scopes[0]


def _openrouter_provider(source: str = "credits") -> str:
    return openrouter_config.cache_provider(source, openrouter_config.parse_config(None).selector_tag)


def test_openrouter_auto_code_and_balance(tmp_path: Path) -> None:
    item = _openrouter_item(tmp_path, _balance_cache(tmp_path, available=1.50, provider=_openrouter_provider()))
    assert item.model == "openrouter/auto-code"
    assert item.typical_call_microusd == 100_000
    assert item.worst_case_call_microusd == 430_080
    assert item.total_committed_microusd == 1_750_000
    assert item.projected_balance_usd == pytest.approx(-0.25)
    assert any("exceeds available openrouter balance" in warning for warning in item.warnings)


@pytest.mark.parametrize("provider", ["moonshot", "openrouter"])
def test_openrouter_wrong_account_or_stale_balance(tmp_path: Path, provider: str) -> None:
    cache_provider = _openrouter_provider() if provider == "openrouter" else provider
    cache = _balance_cache(tmp_path, provider=cache_provider, captured_at=NOW - 3600)
    item = _openrouter_item(tmp_path, cache)
    assert (item.balance is None) == (provider == "moonshot")
    assert any("run safo-openrouter-balance" in warning for warning in item.warnings)


def test_openrouter_uses_configured_rates_and_refuses_invalid_config(tmp_path: Path) -> None:
    model = "qwen/qwen3-coder"
    path = _write_0600(
        tmp_path / "openrouter.json",
        {"model": model, "prices": {model: {"input": 500_000, "output": 2_000_000}}},
    )
    item = _openrouter_item(tmp_path)
    assert item.model == model
    assert item.typical_call_microusd == 9_000
    path.chmod(0o644)
    with pytest.raises(LeaseError, match="0600"):
        _openrouter_item(tmp_path)
    _write_0600(path, {"model": "unknown"})
    with pytest.raises(LeaseError, match=r"openrouter\.json"):
        _openrouter_item(tmp_path)


def test_openrouter_key_limit_distinguished_from_account_balance(tmp_path: Path) -> None:
    cache = _balance_cache(tmp_path, provider=_openrouter_provider("key"))
    report = lease_preflight.build_preflight_report(
        scopes=["openrouter-api-overflow"],
        ttl="1h",
        budget_usd="1",
        max_calls=2,
        balance_cache_path=cache,
        now=NOW,
    )
    rendered = "\n".join(lease_preflight.format_preflight_report(report))
    assert "key allowance (openrouter" in rendered
    assert "Account credits may be lower" in rendered
    assert "live balance" not in rendered


def test_openrouter_xdg_cache_preserves_kimi_home_balance(tmp_path: Path) -> None:
    report = lease_preflight.build_preflight_report(
        scopes=[KIMI_SCOPE, "openrouter-api-overflow"],
        ttl="2h",
        budget_usd="2",
        max_calls=10,
        balance_cache_path=_balance_cache(tmp_path / "xdg", provider=_openrouter_provider(), available=10),
        fallback_balance_cache_path=_balance_cache(tmp_path, available=15),
        now=NOW,
    )
    assert [item.projected_balance_usd for item in report.scopes] == [13, 8]


@pytest.mark.parametrize(("available", "expected"), [(0.10, 0.0), (0.30, 0.20)])
def test_exact_headroom(tmp_path: Path, available: float, expected: float) -> None:
    item = lease_preflight.build_preflight_report(
        scopes=["openrouter-api-overflow"],
        ttl="1h",
        budget_usd="0.10",
        max_calls=1,
        balance_cache_path=_balance_cache(tmp_path, provider=_openrouter_provider(), available=available),
        now=NOW,
    ).scopes[0]
    assert type(item.projected_balance_usd) is float
    assert item.projected_balance_usd == expected
    assert not any("exhaust" in warning for warning in item.warnings)


def test_openrouter_exhausted_key_allowance(tmp_path: Path) -> None:
    cache = _balance_cache(tmp_path, provider=_openrouter_provider("key"), available=1.50)
    warnings = " ".join(_openrouter_item(tmp_path, cache).warnings)
    assert "will exhaust key allowance" in warnings
    assert "will exhaust credits" not in warnings


def test_openrouter_untagged_cache_rejected_without_config(tmp_path: Path) -> None:
    cache = _balance_cache(tmp_path, provider="openrouter", available=25.0)
    item = _openrouter_item(tmp_path, cache)
    assert item.balance is None and item.projected_balance_usd is None
    assert any("has no OpenRouter config selector" in w and "safo-openrouter-balance" in w for w in item.warnings)


def test_openrouter_large_balance_preserves_microdollar_precision(tmp_path: Path) -> None:
    provider = _openrouter_provider()
    raw = (
        f'{{"accounts":[{{"provider":"{provider}","currency":"USD",'
        f'"available":20000000000.000001,"cash":20000000000.000001,"voucher":0,"captured_at":{NOW - 60}}}]}}\n'
    ).encode()
    cache = _write_0600(tmp_path / ".cache" / "safo" / "api-balance.json", raw)
    item = lease_preflight.build_preflight_report(
        scopes=["openrouter-api-overflow"],
        ttl="1h",
        budget_usd="0.000001",
        max_calls=1,
        active_leases=[_lease_record("openrouter-api-overflow", cap=5_000_000_000_000_000, spent=0) for _ in range(4)],
        balance_cache_path=cache,
        now=NOW,
    ).scopes[0]
    assert item.projected_balance_usd == 0.0
    assert not any("will exhaust" in w for w in item.warnings)


@pytest.mark.parametrize("location", ["primary", "missing_file", "missing_provider"])
def test_openrouter_mismatched_cache_skips_headroom(tmp_path: Path, location: str) -> None:
    cache = _balance_cache(tmp_path, provider="openrouter")
    data = json.loads(cache.read_bytes())
    data["accounts"][0]["selector_tag"] = "0123456789abcdef"
    _write_0600(cache, data)
    primary = {
        "primary": cache,
        "missing_file": tmp_path / "absent",
        "missing_provider": _balance_cache(tmp_path / "xdg"),
    }
    item = lease_preflight.build_preflight_report(
        scopes=["openrouter-api-overflow"],
        ttl="1h",
        budget_usd="1",
        max_calls=1,
        balance_cache_path=primary[location],
        fallback_balance_cache_path=cache,
        now=NOW,
    ).scopes[0]
    assert item.balance is None and item.projected_balance_usd is None
    assert any("different OpenRouter config selector" in w and "safo-openrouter-balance" in w for w in item.warnings)


@pytest.mark.parametrize("field", ["doppler_project", "doppler_config", "doppler_secret"])
def test_openrouter_cache_bound_to_selector_only(tmp_path: Path, field: str) -> None:
    cache = _balance_cache(tmp_path, provider="openrouter")
    config = _write_0600(tmp_path / "openrouter.json", {field: "OTHER" if field == "doppler_secret" else "other"})
    assert _openrouter_item(tmp_path, cache).balance is None
    data = json.loads(cache.read_bytes())
    data["accounts"][0]["selector_tag"] = openrouter_config.parse_config(None).selector_tag
    _write_0600(cache, data)
    assert _openrouter_item(tmp_path, cache).balance is None
    data["accounts"][0]["selector_tag"] = openrouter_config.parse_config(
        config.read_bytes(), tier="pinned"
    ).selector_tag
    _write_0600(cache, data)
    assert _openrouter_item(tmp_path, cache).projected_balance_usd == 23.25


@pytest.mark.parametrize(("source", "code"), [("credits", "c"), ("key", "k")])
def test_openrouter_tagged_cache_provider(tmp_path: Path, source: str, code: str) -> None:
    tag = openrouter_config.parse_config(None).selector_tag
    provider = openrouter_config.cache_provider(source, tag)
    assert provider == f"openrouter-{code}-{tag}"
    assert openrouter_config.parse_cache_provider(provider) == (source, tag)
    assert openrouter_config.parse_cache_provider(provider + "x") is None
    cache = _balance_cache(tmp_path, provider=provider, available=1.50)
    item = _openrouter_item(tmp_path, cache)
    assert item.projected_balance_usd == -0.25
    assert item.balance is not None and item.balance.key_limit == (source == "key")
    _write_0600(tmp_path / "openrouter.json", {"doppler_secret": "OTHER"})
    item = _openrouter_item(tmp_path, cache)
    assert item.balance is None and item.projected_balance_usd is None
    assert any("different OpenRouter config selector" in w for w in item.warnings)


def test_critical_threshold_is_strict(tmp_path: Path) -> None:
    item = lease_preflight.build_preflight_report(
        scopes=[KIMI_SCOPE],
        ttl="1h",
        budget_usd="0.13",
        max_calls=1,
        balance_cache_path=_balance_cache(tmp_path, available=1.13),
        now=NOW,
    ).scopes[0]
    assert item.projected_balance_usd == 1.0
    assert any("is low" in w for w in item.warnings)
    assert not any("critically low" in w for w in item.warnings)


def test_stacked_microdollar_overcommitment(tmp_path: Path) -> None:
    # At this scale a single microdollar is smaller than the gap between floats.
    item = lease_preflight.build_preflight_report(
        scopes=[KIMI_SCOPE],
        ttl="1h",
        budget_usd="0.000001",
        max_calls=1,
        active_leases=[_lease_record(KIMI_SCOPE, cap=5_000_000_000_000_000, spent=0) for _ in range(4)],
        balance_cache_path=_balance_cache(tmp_path, available=20_000_000_000),
        now=NOW,
    ).scopes[0]
    assert item.projected_balance_usd == -0.000001
    assert any("will exhaust credits" in w for w in item.warnings)
