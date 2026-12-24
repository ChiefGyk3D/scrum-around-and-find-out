# SPDX-License-Identifier: Apache-2.0
"""SubQ policy, accounting and transport. No real credentials or vendor traffic."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import socket
import ssl
import stat
import sys
import threading
import time
import warnings
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from safo import bounded, gemini, multipool, pace, poolguard, trust
from safo import overflow as oq
from safo.cyber_tier import CYBER_CLASSES


def _exhausted_readings(*, allow_kimi: bool = False) -> dict[str, multipool.PoolReading]:
    readings: dict[str, multipool.PoolReading] = {
        pool: multipool.PoolReading(
            pool=pool,
            provider="test",
            family=multipool.POOL_FAMILIES[pool],
            mode="lockdown",
            reason="lockdown",
            available=False,
        )
        for pool in ("codex-general", "agy-gemini", "agy-sonnet-3p", "claude-code")
    }
    if allow_kimi:
        readings["kimi"] = multipool.PoolReading(
            pool="kimi",
            provider="test",
            family=multipool.POOL_FAMILIES["kimi"],
            mode="lockdown",
            reason="lockdown",
            available=False,
        )
    readings["llm-local"] = multipool.PoolReading(
        pool="llm-local",
        provider="local",
        family="local",
        mode="unknown",
        reason="unavailable",
        available=False,
    )
    return readings


CFG = oq.SubQConfig(enabled=True)
REQ = oq.SubQRequest("mechanical", "public", CFG.allowed_models[0], "Sort these colors", 100, 500, ("artifact:colors",))
DECISION = multipool.select_pool("mechanical", _exhausted_readings(), data_class="public", allow_subq=True)


class Host:
    def __init__(self, path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.terms = path / "terms"
        self.terms.write_text("restricted-word")
        self.path = path / ".local/state/safo/subq/budget.json"
        monkeypatch.setattr(gemini, "fixed_locations", lambda: gemini.Locations(path, path, path, self.terms))
        self.sources = Mock(return_value={REQ.sources[0]: "public"})
        self.approve = Mock(return_value=True)
        self.key = Mock(return_value="fake-credential-only")
        self.send = Mock(return_value=oq._Reply("sorted"))
        monkeypatch.setattr(oq, "_doppler", self.key)
        monkeypatch.setattr(oq, "_send", self.send)

    def run(
        self,
        req: oq.SubQRequest = REQ,
        cfg: oq.SubQConfig = CFG,
        opt: bool = True,
        decision: multipool.BalanceDecision = DECISION,
    ) -> str:
        return oq.complete(
            cfg, req, allow_subq=opt, decision=decision, verify_sources=self.sources, approve=self.approve
        )

    def denied(self, req: oq.SubQRequest = REQ) -> None:
        with pytest.raises(oq.OverflowDenied):
            self.run(req)
        self.key.assert_not_called()
        self.send.assert_not_called()
        assert not self.path.exists()


@pytest.fixture
def host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Host:
    return Host(tmp_path, monkeypatch)


def test_disabled_never_reads_key_or_sends(host: Host) -> None:
    with pytest.raises(oq.OverflowDenied):
        host.run(cfg=oq.SubQConfig())
    with pytest.raises(oq.OverflowDenied):
        host.run(opt=False)
    host.sources.assert_not_called()
    host.key.assert_not_called()
    host.send.assert_not_called()


@pytest.mark.parametrize("sources", [("private",), ("internal",), ("public", "private"), ("mixed",)])
def test_public_label_cannot_override_private_repo(host: Host, sources: tuple[str, ...]) -> None:
    host.sources.return_value = dict(zip(("artifact:colors", "artifact:other")[: len(sources)], sources, strict=True))
    host.denied(replace(REQ, sources=tuple(host.sources.return_value)))
    host.approve.assert_not_called()


def test_unknown_provenance_or_terms_failure_denied(host: Host) -> None:
    for sources in [(), ("public",), {}, {"artifact:other": "public"}, None, "public"]:
        host.sources.return_value = sources
        host.denied()
    host.sources.return_value = {REQ.sources[0]: "public"}
    host.denied(replace(REQ, prompt="RESTRICTED-word"))
    host.terms.write_text("")
    host.denied()
    host.terms.unlink()
    host.denied()
    host.approve.assert_not_called()


def test_secret_in_outgoing_payload_denied(host: Host) -> None:
    for prompt in ("sk-" + "a" * 32, "SUBQ_API_KEY=private", "ghp_" + "x" * 36):
        host.denied(replace(REQ, prompt=prompt))
    host.approve.assert_not_called()


def test_request_validation(host: Host) -> None:
    for req in (
        replace(REQ, model="other"),
        replace(REQ, max_tokens=True),
        replace(REQ, prompt=" "),
        replace(REQ, sensitivity="internal"),
        replace(REQ, max_microdollars=-1),
    ):
        host.denied(req)
    host.sources.assert_not_called()
    for cap in (4_999_999, 10_000_001, True):
        with pytest.raises(oq.OverflowDenied):
            oq.SubQConfig(prepaid_cap_microdollars=cap)
    assert oq.SubQConfig(prepaid_cap_microdollars=10_000_000).enabled is False


def test_snap_rejected_before_reservation_or_http(host: Host) -> None:
    assert CFG.allowed_models == ("subq-savant-1.4",)
    assert "subq-snap-1.3" not in oq._RATES
    with patch.object(oq.BudgetLedger, "reserve") as reserve:
        host.denied(replace(REQ, model="subq-snap-1.3"))
        reserve.assert_not_called()
    host.sources.assert_not_called()
    host.approve.assert_not_called()


def test_doppler_uses_exact_dev_project_and_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises((ValueError, TypeError)):
        replace(CFG, doppler_config="prd")
    # A writable fake doppler ahead of system dirs on PATH must never execute.
    fake_bin = tmp_path / "fakebin"
    fake_bin.mkdir()
    marker = tmp_path / "ran"
    fake_doppler = fake_bin / "doppler"
    fake_doppler.write_text(f"#!{sys.executable}\nfrom pathlib import Path\nPath({str(marker)!r}).write_text('x')\n")
    fake_doppler.chmod(0o700)
    monkeypatch.setenv("PATH", str(fake_bin) + os.pathsep + os.environ.get("PATH", ""))
    monkeypatch.setenv("SUBQ_API_KEY", "never-use-the-environment")
    with (
        patch.object(trust, "trusted_executable", return_value=None),
        pytest.raises(oq.OverflowDenied, match="Doppler unavailable"),
    ):
        oq._doppler(CFG)
    assert not marker.exists()

    # Verify exact argv, fixed system PATH, stripped SUBQ_API_KEY, and stderr discarded.
    record = tmp_path / "args.json"
    stub = tmp_path / "stub_doppler.py"
    stub.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        f"open({str(record)!r}, 'w').write(json.dumps({{'argv': sys.argv[1:], 'env': dict(os.environ)}}))\n"
        "sys.stderr.write('noise' * 20000)\n"
        "sys.stdout.write('test-placeholder-value\\n')\n"
    )
    stub.chmod(0o700)
    with patch.object(trust, "trusted_executable", return_value=str(stub)):
        assert oq._doppler(CFG) == "test-placeholder-value"
    captured = json.loads(record.read_text())
    assert captured["argv"] == [
        "secrets",
        "get",
        "SUBQ_API_KEY",
        "--plain",
        "--project",
        "ai-keys",
        "--config",
        "dev",
    ]
    assert captured["env"]["PATH"] == os.pathsep.join(trust.SYSTEM_EXECUTABLE_DIRS)
    assert "SUBQ_API_KEY" not in captured["env"]


def test_doppler_bounds_stdout_and_timeout(tmp_path: Path) -> None:
    flood = tmp_path / "flood.py"
    flood.write_text(f"#!{sys.executable}\nimport sys\nsys.stdout.write('A' * 65536)\n")
    flood.chmod(0o700)
    with (
        patch.object(trust, "trusted_executable", return_value=str(flood)),
        pytest.raises(oq.OverflowDenied, match="too large"),
    ):
        oq._doppler(CFG)

    bad_utf = tmp_path / "bad_utf.py"
    bad_utf.write_text(f"#!{sys.executable}\nimport sys\nsys.stdout.buffer.write(b'\\xff' * 24)\n")
    bad_utf.chmod(0o700)
    with (
        patch.object(trust, "trusted_executable", return_value=str(bad_utf)),
        pytest.raises(oq.OverflowDenied, match="refused"),
    ):
        oq._doppler(CFG)

    fail_exit = tmp_path / "fail_exit.py"
    fail_exit.write_text(
        f"#!{sys.executable}\nimport sys\nsys.stdout.write('test-placeholder-value\\n')\nsys.exit(1)\n"
    )
    fail_exit.chmod(0o700)
    with (
        patch.object(trust, "trusted_executable", return_value=str(fail_exit)),
        pytest.raises(oq.OverflowDenied, match="refused"),
    ):
        oq._doppler(CFG)

    slow = tmp_path / "slow.py"
    slow.write_text(f"#!{sys.executable}\nimport time\ntime.sleep(5)\n")
    slow.chmod(0o700)
    with (
        patch.object(trust, "trusted_executable", return_value=str(slow)),
        patch.object(gemini, "SECRET_TOOL_TIMEOUT", 0.15),
        pytest.raises(oq.OverflowDenied, match="timed out"),
    ):
        oq._doppler(CFG)


def test_approval_bound_to_provider_model_and_request(host: Host) -> None:
    payload = oq._screen(REQ, host.terms)
    expected = oq.Approval("subq", REQ.model, hashlib.sha256(payload).hexdigest(), REQ.max_microdollars)
    host.approve.side_effect = lambda approval: approval == replace(expected, provider="other")
    host.denied()
    host.approve.side_effect = lambda approval: approval == replace(expected, model="other")
    host.denied()
    host.approve.side_effect = lambda approval: approval == expected
    for req in (
        replace(REQ, prompt="Different"),
        replace(REQ, max_tokens=101),
        replace(REQ, max_microdollars=501),
    ):
        host.denied(req)
    assert host.run() == "sorted"
    assert host.send.call_args.args[1] == payload
    state = json.loads(host.path.read_text())
    assert state["spent"] == 500 and not state["pending"]


def test_budget_exact_boundary_and_one_micro_over(tmp_path: Path) -> None:
    path = tmp_path / "budget"
    ledger = oq.BudgetLedger(path, 5_000_000)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    for amount, threshold in [(2_500_000, 50), (1_500_000, 80), (1_000_000, 100)]:
        with pytest.warns(UserWarning, match=f"{threshold}%"):
            ledger.reserve(amount)
    with pytest.raises(oq.OverflowDenied):
        oq.BudgetLedger(path, 5_000_000).reserve(1)
    path.unlink()
    with pytest.raises(oq.OverflowDenied):
        oq.BudgetLedger(path, 5_000_000)


def test_threshold_warning_as_error_leaves_no_reservation(tmp_path: Path) -> None:
    path = tmp_path / "budget"
    ledger = oq.BudgetLedger(path, 5_000_000)
    with warnings.catch_warnings():
        warnings.simplefilter("error", UserWarning)
        with pytest.raises(UserWarning, match="50%"):
            ledger.reserve(2_500_000)
    assert oq.BudgetLedger(path, 5_000_000).used() == 0
    assert json.loads(path.read_text())["pending"] == {}


@pytest.mark.parametrize("counter", ["completed_requests", "prompt_tokens", "completion_tokens"])
@pytest.mark.parametrize("invalid", [True, -1, 1.5, 2**63])
def test_invalid_ledger_counter(tmp_path: Path, counter: str, invalid: object) -> None:
    path = tmp_path / "budget"
    oq.BudgetLedger(path, 5_000_000)
    state = json.loads(path.read_text())
    state[counter] = invalid
    path.write_text(json.dumps(state))
    with pytest.raises(oq.OverflowDenied, match="invalid budget ledger"):
        oq.BudgetLedger(path, 5_000_000)


def test_legacy_ledger_preserves_spend_and_pending(tmp_path: Path) -> None:
    path = tmp_path / "budget"
    ledger = oq.BudgetLedger(path, 5_000_000)
    rid = ledger.reserve(10)
    path.write_text(json.dumps({"cap": ledger.cap, "spent": 12, "pending": {rid: 10}, "frozen": False}))
    reopened = oq.BudgetLedger(path, ledger.cap)
    assert reopened.used() == 22
    reopened.settle(rid, 2, usage=(10, 2))
    state = json.loads(path.read_text())
    assert state["spent"] == 14 and not state["pending"]
    assert (state["completed_requests"], state["prompt_tokens"], state["completion_tokens"]) == (1, 10, 2)


def test_large_legacy_ledger_drains_on_settle_and_refuses_new_reserve(tmp_path: Path) -> None:
    path = tmp_path / "budget"
    ledger = oq.BudgetLedger(path, 5_000_000)
    # Construct a legacy ledger whose compact size fits bounded.MAX_BYTES,
    # while expanded pending_meta exceeds bounded.MAX_BYTES.
    pending = {f"{i:032x}": 1 for i in range(10_000)}
    compact = json.dumps({"cap": ledger.cap, "spent": 0, "pending": pending, "frozen": False})
    assert len(compact) < bounded.MAX_BYTES
    path.write_text(compact)
    reopened = oq.BudgetLedger(path, ledger.cap)
    assert reopened.used() == 10_000
    with pytest.raises(oq.OverflowDenied, match="budget ledger full"):
        reopened.reserve(1)
    first_id = f"{0:032x}"
    reopened.settle(first_id, 1, usage=(5, 2))
    assert reopened.used() == 10_000
    state = json.loads(path.read_text())
    assert first_id not in state["pending"] and len(state["pending"]) == 9_999
    assert state["spent"] == 1 and state["completed_requests"] == 1


def test_counter_overflow_preserves_ledger(tmp_path: Path) -> None:
    path = tmp_path / "budget"
    ledger = oq.BudgetLedger(path, 5_000_000)
    rid = ledger.reserve(10)
    state = json.loads(path.read_text())
    state["prompt_tokens"] = 2**63 - 1
    path.write_text(json.dumps(state))
    with pytest.raises(oq.OverflowDenied, match="counter overflow"):
        ledger.settle(rid, 1, usage=(1, 0))
    assert json.loads(path.read_text()) == state


def test_invalid_ledger_and_settlement(tmp_path: Path) -> None:
    path = tmp_path / "budget"
    ledger = oq.BudgetLedger(path, 5_000_000)
    with pytest.raises(oq.OverflowDenied):
        ledger.reserve(True)
    rid = ledger.reserve(5)
    ledger.settle(rid, 3)
    assert ledger.used() == 3
    with pytest.raises(oq.OverflowDenied):
        ledger.settle(rid, 0)
    with pytest.raises(oq.OverflowDenied):
        ledger.settle(ledger.reserve(5), 6)
    with pytest.raises(oq.OverflowDenied):
        ledger.reserve(1)
    path.write_text("{}")
    with pytest.raises(oq.OverflowDenied):
        ledger.used()


def test_concurrent_reservations_cannot_overspend(tmp_path: Path) -> None:
    ledger = oq.BudgetLedger(tmp_path / "budget", 5_000_000)

    def attempt(_: int) -> bool:
        try:
            ledger.reserve(1_000_000)
            return True
        except oq.OverflowDenied:
            return False

    with pytest.warns(UserWarning), ThreadPoolExecutor(max_workers=8) as pool:
        assert sum(pool.map(attempt, range(16))) == 5
    assert ledger.used() == 5_000_000


def test_exhausted_budget_never_reads_key(host: Host) -> None:
    ledger = oq.BudgetLedger(host.path, CFG.prepaid_cap_microdollars)
    with pytest.warns(UserWarning):
        ledger.reserve(CFG.prepaid_cap_microdollars)
    with pytest.raises(oq.OverflowDenied, match="exhausted"):
        host.run()
    host.approve.assert_called_once()
    host.key.assert_not_called()
    host.send.assert_not_called()


def test_timeout_preserves_reservation_without_retry(host: Host) -> None:
    host.send.side_effect = TimeoutError(REQ.prompt + host.key.return_value)
    with pytest.raises(oq.OverflowDenied) as error:
        host.run()
    assert REQ.prompt not in str(error.value) and host.key.return_value not in str(error.value)
    host.send.assert_called_once()
    assert sum(json.loads(host.path.read_text())["pending"].values()) == 500


def test_reservation_precedes_doppler_and_failed_read_releases(host: Host) -> None:
    def unavailable(cfg: oq.SubQConfig) -> str:
        assert oq.BudgetLedger(host.path, cfg.prepaid_cap_microdollars).used() == 500
        raise OSError("unavailable")

    host.key.side_effect = unavailable
    with pytest.raises(oq.OverflowDenied, match="credential"):
        host.run()
    host.send.assert_not_called()
    assert oq.BudgetLedger(host.path, CFG.prepaid_cap_microdollars).used() == 0


def test_redirect_refused_and_response_size_bounded(tmp_path: Path) -> None:
    terms = tmp_path / "terms"
    terms.write_text("restricted-word")
    body = oq._screen(REQ, terms)
    assert json.loads(body)["stream"] is False
    with patch.object(http.client, "HTTPSConnection") as https:
        connection = https.return_value
        response = connection.getresponse.return_value.__enter__.return_value
        response.status = 302
        with pytest.raises(oq.OverflowDenied, match="status"):
            oq._send(CFG, body, "test-key")
        connection.request.assert_called_once()
        response.read1.assert_not_called()
        context = https.call_args.kwargs["context"]
        assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
        assert https.call_args.args == ("api.subq.ai",)
        assert connection.request.call_args.args[:3] == ("POST", "/v1/chat/completions", body)
        response.status = 200
        response.read1.side_effect = [b"x" * 65536] * 16 + [b"x"]
        with pytest.raises(ValueError, match="size"):
            oq._send(CFG, body, "test-key")
        response.read1.assert_called_with(1)
        response.length = None
        response.read1.side_effect = [b'{"choices":[{"message":{"content":"ok"}}]}', b""]
        assert oq._send(CFG, body, "test-key") == oq._Reply("ok")


def test_source_manifest_must_match_exactly(host: Host) -> None:
    for sources in ((), (" ",), ("artifact:colors", "artifact:colors"), ("artifact:colors", "artifact:other")):
        host.denied(replace(REQ, sources=sources))
    host.approve.assert_not_called()


def test_only_selector_can_mark_eligibility(host: Host) -> None:
    fake = multipool.BalanceDecision(None, None, "mechanical", DECISION.reason, "unknown")
    object.__setattr__(fake, "_origin", getattr(multipool, "_SUBQ_ELIGIBLE", object()))
    clone = replace(DECISION)
    assert clone == DECISION
    for decision in (fake, clone):
        with pytest.raises(oq.OverflowDenied):
            host.run(decision=decision)
    host.sources.assert_not_called()
    assert host.run(decision=DECISION) == "sorted"


@pytest.mark.parametrize(("field", "value"), [("pool", "llm-local"), ("reason", "balanced"), ("mode", "normal")])
def test_changed_selector_decision_denied(host: Host, field: str, value: str) -> None:
    decision = multipool.select_pool("mechanical", _exhausted_readings(), data_class="public", allow_subq=True)
    object.__setattr__(decision, field, value)
    assert not decision.subq_eligible
    with pytest.raises(oq.OverflowDenied):
        host.run(decision=decision)
    host.sources.assert_not_called()


def test_missing_or_unknown_pool_readings_cannot_unlock_subq(host: Host) -> None:
    # Empty readings fail closed.
    empty = multipool.select_pool("mechanical", {}, data_class="public", allow_subq=True)
    assert empty.reason == "no-eligible-pool" and not empty.subq_eligible
    with pytest.raises(oq.OverflowDenied):
        host.run(decision=empty)

    # Missing a single ordinary cloud pool fails closed.
    missing_one = _exhausted_readings()
    del missing_one["codex-general"]
    assert multipool.select_pool("mechanical", missing_one, data_class="public", allow_subq=True).reason == (
        "no-eligible-pool"
    )

    # An unknown/stale reading on any ordinary cloud pool fails closed.
    unknown_one = _exhausted_readings()
    unknown_one["agy-gemini"] = replace(unknown_one["agy-gemini"], mode="unknown", reason="stale")
    assert multipool.select_pool("mechanical", unknown_one, data_class="public", allow_subq=True).reason == (
        "no-eligible-pool"
    )

    # A stale-lower-bound lockdown reading or stale age fails closed.
    stale_lockdown = _exhausted_readings()
    stale_lockdown["agy-gemini"] = replace(stale_lockdown["agy-gemini"], reason=pace.STALE_LOWER_BOUND)
    assert multipool.select_pool("mechanical", stale_lockdown, data_class="public", allow_subq=True).reason == (
        "no-eligible-pool"
    )
    aged_lockdown = _exhausted_readings()
    aged_lockdown["codex-general"] = replace(aged_lockdown["codex-general"], age=pace.STALE_SECONDS + 1.0)
    assert multipool.select_pool("mechanical", aged_lockdown, data_class="public", allow_subq=True).reason == (
        "no-eligible-pool"
    )

    # Missing llm-local reading without explicit local_available=False fails closed.
    no_local = _exhausted_readings()
    del no_local["llm-local"]
    assert multipool.select_pool("mechanical", no_local, data_class="public", allow_subq=True).reason == (
        "no-eligible-pool"
    )
    assert (
        multipool.select_pool(
            "mechanical", no_local, data_class="public", allow_subq=True, local_available=False
        ).reason
        == DECISION.reason
    )


def test_reservation_floor(host: Host) -> None:
    req = replace(REQ, prompt="色" * 100)
    floor = (len(oq._screen(req, host.terms)) + 5 * req.max_tokens + 9) // 10
    host.denied(replace(req, max_microdollars=1))
    host.denied(replace(req, max_microdollars=floor - 1))
    host.denied(replace(req, max_tokens=4096, max_microdollars=floor))
    with patch.dict(oq._RATES, clear=True):
        host.denied(req)
    host.approve.assert_not_called()
    assert host.run(replace(req, max_microdollars=floor)) == "sorted"


SEND = oq._send


@pytest.mark.parametrize("status", [400, 401, 403, 404, 422])
def test_definitive_rejection_releases_reservation(host: Host, status: int) -> None:
    host.send.side_effect = SEND
    with patch.object(http.client, "HTTPSConnection") as https:
        response = https.return_value.getresponse.return_value.__enter__.return_value
        response.status = status
        response.length = 0
        with pytest.raises(oq.OverflowDenied, match="reservation released"):
            host.run()
        https.return_value.request.assert_called_once()
    state = json.loads(host.path.read_text())
    assert state["spent"] == 0 and not state["pending"]
    assert state["completed_requests"] == 0


@pytest.mark.parametrize("status", [400, 422])
def test_deadline_during_rejection_cleanup_releases_reservation(host: Host, status: int) -> None:
    host.send.side_effect = SEND
    with patch.object(http.client, "HTTPSConnection") as https, patch.object(oq, "time") as clock:
        clock.monotonic.return_value = 0.0
        response = https.return_value.getresponse.return_value
        response.__enter__.return_value.status = status
        response.__enter__.return_value.length = 0

        def expire(*args: object) -> None:
            clock.monotonic.return_value = oq._TIMEOUT_SECONDS

        response.__exit__.side_effect = expire
        with pytest.raises(oq.OverflowDenied, match="reservation released") as error:
            host.run()
        assert isinstance(error.value.__context__, oq._RequestRejected)
    state = json.loads(host.path.read_text())
    assert state["spent"] == 0 and not state["pending"]


@pytest.mark.parametrize("status", [408, 429, 500, 200, 422, None])
def test_ambiguous_response_keeps_reservation(host: Host, status: int | None) -> None:
    host.send.side_effect = SEND
    with patch.object(http.client, "HTTPSConnection") as https:
        connection = https.return_value
        if status is None:
            connection.getresponse.side_effect = TimeoutError()
        else:
            response = connection.getresponse.return_value.__enter__.return_value
            response.status = status
            response.length = 10 if status in (200, 422) else 0
            response.read1.return_value = b""
        with pytest.raises(oq.OverflowDenied, match="reservation retained"):
            host.run()
        connection.request.assert_called_once()
    state = json.loads(host.path.read_text())
    assert state["spent"] == 0 and list(state["pending"].values()) == [REQ.max_microdollars]


def test_usage_settlement(host: Host) -> None:
    host.send.side_effect = SEND
    with patch.object(http.client, "HTTPSConnection") as https:
        response = https.return_value.getresponse.return_value.__enter__.return_value
        response.status = 200
        response.length = None
        response.read1.side_effect = [
            b'{"choices":[{"message":{"content":"ok"}}],',
            b'"usage":{"prompt_tokens":31,"completion_tokens":7}}',
            b"",
        ]
        assert host.run() == "ok"
    state = json.loads(host.path.read_text())
    assert state["spent"] == 7 and not state["pending"]
    assert (state["completed_requests"], state["prompt_tokens"], state["completion_tokens"]) == (1, 31, 7)


def test_usage_totals_survive_reloads(host: Host) -> None:
    host.send.side_effect = [oq._Reply("one", (31, 7)), oq._Reply("two"), oq._Reply("three", (9, 2))]
    for expected in ("one", "two", "three"):
        assert host.run() == expected
    assert oq.BudgetLedger(host.path, CFG.prepaid_cap_microdollars).used() == 509
    state = json.loads(host.path.read_text())
    assert (state["completed_requests"], state["prompt_tokens"], state["completion_tokens"]) == (3, 40, 9)


def test_usage_overrun_freezes_budget(host: Host) -> None:
    host.send.return_value = oq._Reply("ok", (10001, 1))
    with pytest.raises(oq.OverflowDenied, match="frozen"):
        host.run()
    state = json.loads(host.path.read_text())
    assert state["spent"] == 1001 and state["frozen"]


def test_trickle_deadline_retains_reservation(host: Host) -> None:
    now = 0.0

    def trickle(size: int) -> bytes:
        nonlocal now
        now += 11
        return b"x"

    host.send.side_effect = SEND
    with patch.object(http.client, "HTTPSConnection") as https, patch.object(oq, "time") as clock:
        clock.monotonic.side_effect = lambda: now
        connection = https.return_value
        response = connection.getresponse.return_value.__enter__.return_value
        response.status = 200
        response.read1.side_effect = trickle
        with pytest.raises(oq.OverflowDenied, match="reservation retained") as error:
            host.run()
        assert isinstance(error.value.__context__, TimeoutError)
        assert response.read1.call_count == 3
        connection.sock.settimeout.assert_called_with(8)
        connection.close.assert_called_once()
    assert sum(json.loads(host.path.read_text())["pending"].values()) == 500


def test_deadline_includes_headers() -> None:
    client, peer = socket.socketpair()
    with client, peer, patch.object(http.client, "HTTPSConnection") as https:
        connection = https.return_value
        connection.sock = client

        def headers() -> None:
            # A header parser can perform multiple reads within a single getresponse.
            client.settimeout(2)
            assert client.recv(1) == b""

        connection.getresponse.side_effect = headers
        with patch.object(oq, "_TIMEOUT_SECONDS", 0.2), pytest.raises(TimeoutError, match="deadline"):
            SEND(CFG, b"{}", "test-key")
        connection.getresponse.assert_called_once()


@pytest.mark.parametrize(
    "usage_json",
    [
        b'"usage":{"prompt_tokens":true,"completion_tokens":-1}}',
        b'"usage":{"prompt_tokens":1,"completion_tokens":0}}',
        b'"usage":{"prompt_tokens":0,"completion_tokens":5}}',
    ],
)
def test_invalid_usage_retains_reservation(host: Host, usage_json: bytes) -> None:
    host.send.side_effect = SEND
    with patch.object(http.client, "HTTPSConnection") as https:
        response = https.return_value.getresponse.return_value.__enter__.return_value
        response.status = 200
        response.length = None
        response.read1.side_effect = [
            b'{"choices":[{"message":{"content":"ok"}}],',
            usage_json,
            b"",
        ]
        with pytest.raises(oq.OverflowDenied, match="reservation retained"):
            host.run()
    assert sum(json.loads(host.path.read_text())["pending"].values()) == 500


def test_ambiguous_and_settled_reconciliation_metadata(host: Host) -> None:
    req1 = replace(REQ, prompt="Sort red blue")
    req2 = replace(REQ, prompt="Sort green yellow")
    sha1 = hashlib.sha256(oq._screen(req1, host.terms)).hexdigest()
    sha2 = hashlib.sha256(oq._screen(req2, host.terms)).hexdigest()
    assert sha1 != sha2

    host.send.side_effect = TimeoutError("timed out")
    with pytest.raises(oq.OverflowDenied, match="reservation retained"):
        host.run(req1)
    with pytest.raises(oq.OverflowDenied, match="reservation retained"):
        host.run(req2)

    state = json.loads(host.path.read_text())
    assert len(state["pending"]) == 2
    assert set(state["pending_meta"]) == set(state["pending"])
    digests = {entry["request_sha256"] for entry in state["pending_meta"].values()}
    assert digests == {sha1, sha2}
    for entry in state["pending_meta"].values():
        assert entry["model"] == REQ.model
        assert entry["reserved_microdollars"] == REQ.max_microdollars
        assert entry["reserved_at"].endswith("Z")
    raw_text = host.path.read_text()
    assert req1.prompt not in raw_text and req2.prompt not in raw_text and host.key.return_value not in raw_text

    # Settled call persists history with reservation_id, model, digest, usage, and timestamps.
    host.send.side_effect = None
    host.send.return_value = oq._Reply("ok", (12, 3))
    assert host.run(REQ) == "ok"
    settled = json.loads(host.path.read_text())
    assert len(settled["history"]) == 1
    rec = settled["history"][0]
    assert rec["model"] == REQ.model
    assert rec["request_sha256"] == hashlib.sha256(oq._screen(REQ, host.terms)).hexdigest()
    assert rec["outcome"] == "settled"
    assert rec["prompt_tokens"] == 12 and rec["completion_tokens"] == 3
    assert rec["reserved_at"].endswith("Z") and rec["settled_at"].endswith("Z")

    # Removing a pending_meta entry from a current ledger fails closed.
    tampered = json.loads(host.path.read_text())
    rid = next(iter(tampered["pending_meta"]))
    del tampered["pending_meta"][rid]
    host.path.write_text(json.dumps(tampered))
    with pytest.raises(oq.OverflowDenied, match="invalid budget ledger"):
        oq.BudgetLedger(host.path, CFG.prepaid_cap_microdollars)

    # Unhashable history outcome values fail closed as OverflowDenied, not TypeError.
    bad_outcomes: tuple[object, ...] = ([], {"status": "settled"})
    for bad_outcome in bad_outcomes:
        bad_history = json.loads(json.dumps(settled))
        bad_history["history"][0]["outcome"] = bad_outcome
        host.path.write_text(json.dumps(bad_history))
        with pytest.raises(oq.OverflowDenied, match="invalid budget ledger"):
            oq.BudgetLedger(host.path, CFG.prepaid_cap_microdollars)


def test_stuck_connect_threads_are_bounded() -> None:
    release = threading.Event()
    started = threading.Event()
    active_count = 0
    lock = threading.Lock()

    def hanging_connect() -> None:
        nonlocal active_count
        with lock:
            active_count += 1
        started.set()
        release.wait(timeout=5.0)

    def make_conn() -> Mock:
        conn = Mock(spec=http.client.HTTPSConnection)
        conn.connect.side_effect = hanging_connect
        return conn

    try:
        for _ in range(oq._MAX_INFLIGHT_CONNECTS):
            started.clear()
            with pytest.raises(TimeoutError):
                oq._connect(make_conn(), time.monotonic() + 0.05)
            assert started.wait(timeout=1.0)
        # Next call must fail immediately without spawning another connect thread.
        before = active_count
        with pytest.raises(oq.OverflowDenied, match="connection slots exhausted"):
            oq._connect(make_conn(), time.monotonic() + 1.0)
        assert active_count == before
    finally:
        release.set()
    # Wait briefly for blocked worker threads to release slots, then verify recovery.
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        if oq._CONNECT_SLOTS.acquire(blocking=False):
            oq._CONNECT_SLOTS.release()
            break
        time.sleep(0.02)
    conn = Mock(spec=http.client.HTTPSConnection)
    oq._connect(conn, time.monotonic() + 1.0)
    conn.connect.assert_called_once()


def test_regular_pool_available_skips_overflow(host: Host) -> None:
    decision = multipool.select_pool("mechanical", {}, data_class="public", allow_subq=True, local_available=True)
    assert decision.pool == "llm-local"
    with pytest.raises(oq.OverflowDenied):
        host.run(decision=decision)
    host.key.assert_not_called()
    assert DECISION.pool is None and DECISION.reason == "subq-eligible-pending-approval"
    assert multipool.select_pool("mechanical", _exhausted_readings(), data_class="public").reason == "no-eligible-pool"
    assert (
        multipool.select_pool("mechanical", _exhausted_readings(), allow_subq=True).reason == "local-pool-unavailable"
    )
    assert (
        multipool.select_pool("mechanical", _exhausted_readings(), data_class="internal", allow_subq=True).reason
        == "no-eligible-pool"
    )


def test_security_review_never_uses_overflow(host: Host) -> None:
    for task in CYBER_CLASSES:
        host.denied(replace(REQ, task_class=task))
        if task in multipool.VALID_CLASSES:
            decision = multipool.select_pool(
                task, _exhausted_readings(), author_family="openai", allow_subq=True, data_class="public"
            )
            assert "subq" not in decision.reason and decision.pool != "subq"
    host.sources.assert_not_called()


def test_cli_eligibility(capsys: pytest.CaptureFixture[str]) -> None:
    args = ["--balance", "--task-class", "mechanical", "--data-class", "public", "--json"]
    ready = dict.fromkeys(poolguard.WORKER_POOLS, poolguard.READY)
    with patch.object(poolguard, "pool_readiness", return_value=ready):
        with patch.object(multipool, "collect_pool_readings", return_value={}):
            assert pace.run([*args, "--allow-subq"]) == 0
            assert json.loads(capsys.readouterr().out)["reason"] == "no-eligible-pool"
        with patch.object(multipool, "collect_pool_readings", return_value=_exhausted_readings()):
            assert pace.run(args) == 0
            assert json.loads(capsys.readouterr().out)["reason"] == "no-eligible-pool"
            assert pace.run([*args, "--allow-subq"]) == 0
            assert json.loads(capsys.readouterr().out)["reason"] == DECISION.reason

    # Unconfigured/unavailable or unknown worker readiness fails closed; explicit disabled still honors active pools.
    invalid = dict.fromkeys(poolguard.WORKER_POOLS, poolguard.Readiness("unavailable", "invalid-runner"))
    unknown_one = {**ready, "agy-gemini": poolguard.Readiness("unknown", "stale-health")}
    disabled_one = {**ready, "agy-sonnet-3p": poolguard.DISABLED}
    with patch.object(multipool, "collect_pool_readings", return_value=_exhausted_readings()):
        for state, expected in (
            (invalid, "no-eligible-pool"),
            (unknown_one, "no-eligible-pool"),
            (disabled_one, DECISION.reason),
        ):
            with patch.object(poolguard, "pool_readiness", return_value=state):
                assert pace.run([*args, "--allow-subq"]) == 0
                assert json.loads(capsys.readouterr().out)["reason"] == expected
