# SPDX-License-Identifier: Apache-2.0
"""Zero-trust and cellular failover resilience tests (SAFO #1208, companion SHIT #394).

Covers transient transport switchover recovery vs. sustained outage fail-loud behavior across:
1. Local-LLM probe retry and consecutive-failure hysteresis (`safo.ollama`, `safo.hooks`, `safo.agentsfile`)
2. Bounded transient retry within `--timeout` in `safo-wait-ci` (`safo.ship`)
3. Bounded single-retry grace in remote offload preflight (`safo.heavy`, `safo.runner_check`)
"""

from __future__ import annotations

import datetime as dt
import email.message
import io
import json
import os
import shlex
import shutil
import socket
import subprocess
import threading
import time
import urllib.error
from pathlib import Path
from typing import Any

import pytest
import yaml

from agentsdata import A_MODELS, agents_dict, agents_with
from fakeollama import FakeOllama
from hooksdata import agents_file, hooks, probe_file, set_probe
from safo import heavy, netguard, ship, tracking
from safo import hooks as safo_hooks
from safo import runner_check as rc
from safo.agentsfile import Endpoint, parse_agents
from safo.errors import ConfigError
from safo.ollama import (
    DEFAULT_PROBE_RETRIES,
    DEFAULT_PROBE_RETRY_DELAY,
    MAX_PROBE_RETRIES,
    MAX_PROBE_RETRY_DELAY,
    Probe,
    jittered_delay,
    probe,
)
from safo.schema import _safe_load

# ---------------------------------------------------------------------------
# 1. Local-LLM probe bounded retry & consecutive-failure hysteresis
# ---------------------------------------------------------------------------


def _endpoint(url: str) -> Endpoint:
    return agents_with(url, url).agent("ollama").endpoints[0]


def test_ollama_probe_recovers_from_transient_drops_with_bounded_jittered_backoff(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = 0
    slept: list[float] = []

    def flaky(url: str, *, data: bytes | None, timeout: float, **kw: Any) -> Any:
        nonlocal calls
        calls += 1
        if calls <= 2:
            raise urllib.error.URLError(ConnectionResetError("connection reset by peer"))
        if url.endswith("/api/tags"):
            return {"models": [{"name": A_MODELS[0]}]}
        return {"models": [{"name": A_MODELS[0], "context_length": 8192}]}

    monkeypatch.setattr("safo.ollama._request", flaky)
    result = probe(
        _endpoint("http://127.0.0.1:11434"),
        timeout=3.0,
        retries=2,
        retry_delay=0.5,
        sleep=slept.append,
        rng=lambda: 0.5,
    )
    assert result.reachable is True
    assert result.attempts == 3
    assert result.transient is False
    assert result.loaded == (A_MODELS[0],)
    assert result.context_for(A_MODELS[0]) == 8192
    assert len(slept) == 2
    assert slept == [pytest.approx(0.375), pytest.approx(0.75)]


def test_ollama_probe_sustained_outage_fails_cleanly_after_bounded_retries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    attempts = 0
    slept: list[float] = []

    def always_down(url: str, *, data: bytes | None, timeout: float, **kw: Any) -> Any:
        nonlocal attempts
        attempts += 1
        raise TimeoutError("timed out")

    monkeypatch.setattr("safo.ollama._request", always_down)
    result = probe(
        _endpoint("http://127.0.0.1:11434"),
        timeout=3.0,
        retries=2,
        retry_delay=0.4,
        sleep=slept.append,
        rng=lambda: 0.0,
    )
    assert result.reachable is False
    assert result.attempts == 3
    assert result.transient is True
    assert result.error == "TimeoutError"
    assert attempts == 3
    assert len(slept) == 2


def test_ollama_probe_retries_http_5xx_and_recovers(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = 0
    slept: list[float] = []

    def flaky_503(url: str, *, data: bytes | None, timeout: float, **kw: Any) -> Any:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise urllib.error.HTTPError(url, 503, "Service Unavailable", email.message.Message(), None)
        return {"models": [{"name": A_MODELS[0]}]}

    monkeypatch.setattr("safo.ollama._request", flaky_503)
    result = probe(
        _endpoint("http://127.0.0.1:11434"),
        retries=2,
        retry_delay=0.2,
        sleep=slept.append,
        rng=lambda: 1.0,
    )
    assert result.reachable is True
    assert result.attempts == 2
    assert len(slept) == 1


@pytest.mark.parametrize(
    "exc",
    [
        netguard.BlockedDestinationError("blocked"),
        urllib.error.HTTPError("http://127.0.0.1/api/tags", 302, "Found", email.message.Message(), None),
        urllib.error.HTTPError("http://127.0.0.1/api/tags", 404, "Not Found", email.message.Message(), None),
        ValueError("malformed json"),
    ],
)
def test_ollama_probe_never_retries_permanent_or_security_errors(
    monkeypatch: pytest.MonkeyPatch, exc: BaseException
) -> None:
    calls = 0
    slept: list[float] = []

    def fail(url: str, *, data: bytes | None, timeout: float, **kw: Any) -> Any:
        nonlocal calls
        calls += 1
        raise exc

    monkeypatch.setattr("safo.ollama._request", fail)
    result = probe(
        _endpoint("http://127.0.0.1:11434"),
        retries=3,
        retry_delay=0.5,
        sleep=slept.append,
    )
    assert result.reachable is False
    assert result.attempts == 1
    assert result.transient is False
    assert calls == 1
    assert slept == []


def test_ollama_probe_respects_hard_deadline_and_never_sleeps_past_it(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [100.0]
    slept: list[float] = []

    def fake_sleep(seconds: float) -> None:
        slept.append(seconds)
        now[0] += seconds

    def slow_fail(url: str, *, data: bytes | None, timeout: float, **kw: Any) -> Any:
        now[0] += 1.0
        raise urllib.error.URLError("down")

    monkeypatch.setattr("safo.ollama._request", slow_fail)
    result = probe(
        _endpoint("http://127.0.0.1:11434"),
        timeout=3.0,
        retries=5,
        retry_delay=2.0,
        deadline=101.2,
        sleep=fake_sleep,
        clock=lambda: now[0],
        rng=lambda: 1.0,
    )
    assert result.reachable is False
    assert result.attempts == 1
    assert slept == []
    assert now[0] <= 101.2


@pytest.mark.parametrize(
    "kwargs",
    [
        {"retries": -1},
        {"retries": MAX_PROBE_RETRIES + 1},
        {"retries": True},
        {"retry_delay": -0.1},
        {"retry_delay": MAX_PROBE_RETRY_DELAY + 0.1},
        {"retry_delay": float("nan")},
        {"timeout": 0.0},
        {"timeout": float("inf")},
        {"deadline": float("inf")},
    ],
)
def test_ollama_probe_rejects_invalid_bounds(kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        probe(_endpoint("http://127.0.0.1:11434"), **kwargs)


def test_jittered_delay_is_bounded_even_for_huge_retry_index() -> None:
    assert jittered_delay(0.0, 0) == 0.0
    assert jittered_delay(-1.0, 0) == 0.0
    assert jittered_delay(float("nan"), 0) == 0.0
    assert jittered_delay(1.0, 100, rng=lambda: 1.0) == MAX_PROBE_RETRY_DELAY
    assert jittered_delay(1.0, 0, rng=lambda: 0.0) == pytest.approx(0.5)


def test_probe_default_retries_absorb_two_second_immediate_refusal_failover(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Even under worst-case minimum jitter and instant ECONNREFUSED, defaults cover a >= 2s failover."""
    now = [0.0]
    slept: list[float] = []

    def fake_sleep(seconds: float) -> None:
        slept.append(seconds)
        now[0] += seconds

    def refused_until_2s(url: str, *, data: bytes | None, timeout: float, **kw: Any) -> Any:
        if now[0] < 2.0:
            raise urllib.error.URLError(ConnectionRefusedError("connection refused"))
        return {"models": [{"name": A_MODELS[0]}]}

    monkeypatch.setattr("safo.ollama._request", refused_until_2s)
    result = probe(
        _endpoint("http://127.0.0.1:11434"),
        retries=DEFAULT_PROBE_RETRIES,
        retry_delay=DEFAULT_PROBE_RETRY_DELAY,
        sleep=fake_sleep,
        clock=lambda: now[0],
        rng=lambda: 0.0,  # minimum jitter bound
    )
    assert result.reachable is True
    assert result.attempts == 3
    assert sum(slept) >= 2.0


@pytest.mark.parametrize("outage_seconds", [2.0, 5.0, 10.0, 11.0])
@pytest.mark.parametrize("rng_value", [0.0, 0.5, 1.0])
def test_probe_default_retries_cover_immediate_refusal_up_to_wall_ceiling(
    monkeypatch: pytest.MonkeyPatch, outage_seconds: float, rng_value: float
) -> None:
    """Default retries absorb 2-11s immediate-refusal switchovers across all jitter bounds inside PROBE_WALL_SECONDS."""
    now = [0.0]

    def fake_sleep(seconds: float) -> None:
        now[0] += seconds

    def refused_until_recovery(url: str, *, data: bytes | None, timeout: float, **kw: Any) -> Any:
        if now[0] < outage_seconds:
            raise urllib.error.URLError(ConnectionRefusedError("connection refused"))
        return {"models": [{"name": A_MODELS[0]}]}

    monkeypatch.setattr("safo.ollama._request", refused_until_recovery)
    result = probe(
        _endpoint("http://127.0.0.1:11434"),
        retries=DEFAULT_PROBE_RETRIES,
        retry_delay=DEFAULT_PROBE_RETRY_DELAY,
        deadline=safo_hooks.PROBE_WALL_SECONDS,
        sleep=fake_sleep,
        clock=lambda: now[0],
        rng=lambda: rng_value,
    )
    assert result.reachable is True
    assert now[0] <= safo_hooks.PROBE_WALL_SECONDS


def test_probe_fifteen_second_outage_stops_inside_hook_margin_and_hysteresis_bridges_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A 15s outage stops inside PROBE_WALL_SECONDS (3s margin under 15s hook); threshold>=2 bridges."""
    assert safo_hooks.PROBE_WALL_MARGIN_SECONDS >= 3.0
    expected_wall = float(safo_hooks.PROBE_TIMEOUT_SECONDS) - safo_hooks.PROBE_WALL_MARGIN_SECONDS
    assert expected_wall == pytest.approx(safo_hooks.PROBE_WALL_SECONDS)

    now = [0.0]

    def fake_sleep(seconds: float) -> None:
        now[0] += seconds

    def refused_until_15s(url: str, *, data: bytes | None, timeout: float, **kw: Any) -> Any:
        if now[0] < 15.0:
            raise urllib.error.URLError(ConnectionRefusedError("connection refused"))
        return {"models": [{"name": A_MODELS[0]}]}

    monkeypatch.setattr("safo.ollama._request", refused_until_15s)
    ep = _endpoint("http://127.0.0.1:11434")
    first = probe(
        ep,
        retries=DEFAULT_PROBE_RETRIES,
        retry_delay=DEFAULT_PROBE_RETRY_DELAY,
        deadline=safo_hooks.PROBE_WALL_SECONDS,
        sleep=fake_sleep,
        clock=lambda: now[0],
        rng=lambda: 0.0,
    )
    # Single probe must stop cleanly inside PROBE_WALL_SECONDS so SessionStart finishes before the 15s hook timeout.
    assert first.reachable is False
    assert first.transient is True
    assert now[0] <= safo_hooks.PROBE_WALL_SECONDS < safo_hooks.PROBE_TIMEOUT_SECONDS

    # Fresh startup fails closed; an established reachable session with threshold=2 holds across the 12s failed probe
    # and recovers on the next probe once the 15s switchover finishes.
    fresh_state = safo_hooks.probe_state([(ep, first)], 1012.0, previous=None, failure_threshold=2, max_state_age=300)
    assert fresh_state["reachable"] is False

    prior_ok = {
        "ts": 1000.0,
        "reachable": True,
        "last_seen": 1000.0,
        "retries": 0,
        "consecutive_failures": 0,
        "endpoints": [{"general": True, "reachable": True}],
    }
    bridged = safo_hooks.probe_state([(ep, first)], 1012.0, previous=prior_ok, failure_threshold=2, max_state_age=300)
    assert bridged["reachable"] is True
    assert bridged["consecutive_failures"] == 1

    now[0] = 15.5
    recovered = probe(
        ep,
        retries=DEFAULT_PROBE_RETRIES,
        retry_delay=DEFAULT_PROBE_RETRY_DELAY,
        deadline=now[0] + safo_hooks.PROBE_WALL_SECONDS,
        sleep=fake_sleep,
        clock=lambda: now[0],
        rng=lambda: 0.0,
    )
    assert recovered.reachable is True
    after = safo_hooks.probe_state([(ep, recovered)], 1015.5, previous=bridged, failure_threshold=2, max_state_age=300)
    assert after["reachable"] is True
    assert after["consecutive_failures"] == 0
    assert after["last_seen"] == 1015.5


def test_probe_all_bounds_slow_drip_endpoint_with_hard_outer_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    """A slow-drip endpoint sending 1 byte per 0.1s cannot stall probe_all past its outer wall bound."""
    stop = threading.Event()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]

    def drip() -> None:
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                try:
                    conn.recv(4096)
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 500\r\n\r\n{")
                    while not stop.is_set():
                        time.sleep(0.08)
                        conn.sendall(b" ")
                except OSError:
                    pass

    t = threading.Thread(target=drip, daemon=True)
    t.start()
    try:
        doc = agents_with(f"http://127.0.0.1:{port}", f"http://127.0.0.1:{port}")
        monkeypatch.setattr(safo_hooks, "PROBE_WALL_SECONDS", 0.5)
        started = time.monotonic()
        results = safo_hooks.probe_all(doc, wait=None, retries=0)
        elapsed = time.monotonic() - started
    finally:
        stop.set()
        srv.close()
        t.join(timeout=1.0)
    assert elapsed < 1.5
    assert all(not p.reachable and p.transient for _, p in results)


def test_agentsfile_parses_and_validates_probe_hysteresis_settings() -> None:
    defaults = parse_agents(agents_dict())
    assert defaults.hooks.probe_retries == DEFAULT_PROBE_RETRIES
    assert defaults.hooks.probe_retry_delay_seconds == DEFAULT_PROBE_RETRY_DELAY
    assert defaults.hooks.probe_failure_threshold == 1

    raw = agents_dict()
    raw["hooks"]["probe_retries"] = 3
    raw["hooks"]["probe_retry_delay_seconds"] = 1.25
    raw["hooks"]["probe_failure_threshold"] = 2
    parsed = parse_agents(raw)
    assert parsed.hooks.probe_retries == 3
    assert parsed.hooks.probe_retry_delay_seconds == 1.25
    assert parsed.hooks.probe_failure_threshold == 2


@pytest.mark.parametrize(
    "key,bad",
    [
        ("probe_retries", -1),
        ("probe_retries", 6),
        ("probe_retries", True),
        ("probe_retry_delay_seconds", -0.5),
        ("probe_retry_delay_seconds", 5.5),
        ("probe_retry_delay_seconds", float("nan")),
        ("probe_retry_delay_seconds", True),
        ("probe_failure_threshold", 0),
        ("probe_failure_threshold", 6),
        ("probe_failure_threshold", False),
    ],
)
def test_agentsfile_rejects_invalid_probe_hysteresis_settings(key: str, bad: object) -> None:
    raw = agents_dict()
    raw["hooks"][key] = bad
    with pytest.raises(ConfigError, match=f"hooks\\.{key}"):
        parse_agents(raw)


def test_probe_state_records_last_seen_retries_and_consecutive_failures_without_leaking_labels() -> None:
    ep = Endpoint(
        id="secret-node-label",
        url="http://10.99.0.1:11434",
        roles=("general",),
        models=(),
        num_ctx_max=8192,
        think=False,
    )
    ok_probe = Probe(ep.id, ep.url, True, loaded=("secret-model",), attempts=3, transient=False)
    state1 = safo_hooks.probe_state([(ep, ok_probe)], 1000.0, failure_threshold=2, max_state_age=300)
    assert state1["reachable"] is True
    assert state1["last_seen"] == 1000.0
    assert state1["retries"] == 2
    assert state1["consecutive_failures"] == 0
    dumped = json.dumps(state1)
    assert "secret-node-label" not in dumped
    assert "10.99.0.1" not in dumped
    assert "secret-model" not in dumped

    # First transient failure while still fresh: held reachable by hysteresis (threshold=2), failure count recorded.
    down_probe = Probe(ep.id, ep.url, False, error="URLError", attempts=3, transient=True)
    state2 = safo_hooks.probe_state([(ep, down_probe)], 1050.0, previous=state1, failure_threshold=2, max_state_age=300)
    assert state2["reachable"] is True
    assert state2["last_seen"] == 1000.0
    assert state2["retries"] == 2
    assert state2["consecutive_failures"] == 1

    # Second consecutive failure reaches threshold=2: flips reachable=False cleanly.
    state3 = safo_hooks.probe_state([(ep, down_probe)], 1100.0, previous=state2, failure_threshold=2, max_state_age=300)
    assert state3["reachable"] is False
    assert state3["last_seen"] == 1000.0
    assert state3["consecutive_failures"] == 2

    # Recovery resets consecutive_failures to 0 and updates last_seen.
    state4 = safo_hooks.probe_state([(ep, ok_probe)], 1150.0, previous=state3, failure_threshold=2, max_state_age=300)
    assert state4["reachable"] is True
    assert state4["last_seen"] == 1150.0
    assert state4["consecutive_failures"] == 0


def test_probe_state_never_masks_fresh_startup_outage_or_stale_last_seen_or_clock_rollback() -> None:
    ep = _endpoint("http://127.0.0.1:9")
    down = Probe(ep.id, ep.url, False, error="URLError", attempts=3, transient=True)

    # Fresh start (no prior state): even with failure_threshold=3, must declare reachable=False immediately.
    fresh_down = safo_hooks.probe_state([(ep, down)], 1000.0, previous=None, failure_threshold=3, max_state_age=300)
    assert fresh_down["reachable"] is False
    assert fresh_down["last_seen"] is None
    assert fresh_down["consecutive_failures"] == 1

    # Stale last_seen (> max_state_age): must flip reachable=False immediately even at consecutive_failures=1.
    prior_ok = {
        "ts": 1000.0,
        "reachable": True,
        "last_seen": 1000.0,
        "retries": 0,
        "consecutive_failures": 0,
        "endpoints": [{"general": True, "reachable": True}],
    }
    aged_down = safo_hooks.probe_state([(ep, down)], 1301.0, previous=prior_ok, failure_threshold=3, max_state_age=300)
    assert aged_down["reachable"] is False
    assert aged_down["last_seen"] == 1000.0
    assert aged_down["consecutive_failures"] == 1

    # Clock rollback (when < prev_last_seen): must fail closed (reachable=False).
    rollback = safo_hooks.probe_state([(ep, down)], 999.0, previous=prior_ok, failure_threshold=3, max_state_age=300)
    assert rollback["reachable"] is False


@pytest.mark.parametrize("error_name", ["BlockedDestinationError", "HTTPError", "ValueError"])
def test_probe_state_hysteresis_never_holds_reachable_on_non_transient_failure(error_name: str) -> None:
    ep = _endpoint("http://127.0.0.1:9")
    prior_ok = {
        "ts": 1000.0,
        "reachable": True,
        "last_seen": 1000.0,
        "retries": 0,
        "consecutive_failures": 0,
        "endpoints": [{"general": True, "reachable": True}],
    }
    permanent = Probe(ep.id, ep.url, False, error=error_name, attempts=1, transient=False)
    state = safo_hooks.probe_state([(ep, permanent)], 1010.0, previous=prior_ok, failure_threshold=3, max_state_age=300)
    assert state["reachable"] is False
    assert state["consecutive_failures"] == 1
    assert state["last_seen"] == 1000.0


def test_run_probe_persists_last_seen_and_hysteresis_end_to_end(
    _private_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with FakeOllama(A_MODELS, A_MODELS).serve() as server:
        path = agents_file(tmp_path / "agents.yaml", server.url, server.url)
        data = yaml.safe_load(path.read_text())
        data["hooks"]["probe_retries"] = 2
        data["hooks"]["probe_retry_delay_seconds"] = 0.0
        data["hooks"]["probe_failure_threshold"] = 2
        path.write_text(yaml.safe_dump(data))
        path.chmod(0o600)

        t0 = dt.datetime(2026, 12, 21, 12, 0, 0, tzinfo=dt.UTC)
        code, out, _ = hooks("probe", "--agents", str(path), home=_private_home, now=t0)
        assert code == 0 and "REACHABLE" in out
        saved = json.loads(probe_file(_private_home, path).read_text())
        assert saved["reachable"] is True
        assert saved["last_seen"] == saved["ts"]
        assert saved["consecutive_failures"] == 0
        assert saved["retries"] == 0

    # Server is now closed; first probe holds reachable=True (consecutive_failures=1), second flips False.
    code1, out1, _ = hooks("probe", "--agents", str(path), home=_private_home, now=t0 + dt.timedelta(seconds=5))
    assert code1 == 0 and "REACHABLE" in out1
    saved1 = json.loads(probe_file(_private_home, path).read_text())
    assert saved1["reachable"] is True
    assert saved1["consecutive_failures"] == 1
    assert saved1["last_seen"] == saved["last_seen"]
    assert saved1["retries"] >= 2

    code2, out2, _ = hooks("probe", "--agents", str(path), home=_private_home, now=t0 + dt.timedelta(seconds=10))
    assert code2 == 0 and "UNREACHABLE" in out2
    saved2 = json.loads(probe_file(_private_home, path).read_text())
    assert saved2["reachable"] is False
    assert saved2["consecutive_failures"] == 2
    assert saved2["last_seen"] == saved["last_seen"]


def test_concurrent_run_probe_failures_never_lose_failure_counts(
    _private_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two overlapping failed SessionStart probes serialize read+update under file_lock and reach threshold=2."""
    import safo.modes.hooks as hooks_mode

    path = agents_file(
        tmp_path / "agents.yaml",
        "http://127.0.0.1:9",
        "http://127.0.0.1:9",
        probe_retries=0,
        probe_retry_delay_seconds=0.0,
        probe_failure_threshold=2,
    )
    t0 = dt.datetime(2026, 12, 21, 12, 0, 0, tzinfo=dt.UTC)
    state_target = probe_file(_private_home, path)
    state_target.parent.mkdir(parents=True, exist_ok=True)
    safo_hooks.save_state(
        state_target,
        {
            "ts": t0.timestamp(),
            "reachable": True,
            "last_seen": t0.timestamp(),
            "retries": 0,
            "consecutive_failures": 0,
            "endpoints": [{"general": True, "reachable": True}],
        },
    )

    probe_barrier = threading.Barrier(2, timeout=2.0)
    read_barrier = threading.Barrier(2, timeout=0.05)
    concurrent_reads = 0
    real_read_state = safo_hooks.read_state

    def synced_probe_all(doc: Any, *args: Any, **kwargs: Any) -> list[tuple[Endpoint, Probe]]:
        probe_barrier.wait()
        ep = doc.agent("ollama").endpoints[0]
        return [(ep, Probe(ep.id, ep.url, False, error="ConnectionRefusedError", attempts=1, transient=True))]

    def spy_read_state(p: Path | None) -> dict[str, Any] | None:
        nonlocal concurrent_reads
        result = real_read_state(p)
        try:
            read_barrier.wait()
            concurrent_reads += 1
        except threading.BrokenBarrierError:
            pass
        return result

    monkeypatch.setattr(hooks_mode, "probe_all", synced_probe_all)
    monkeypatch.setattr(safo_hooks, "read_state", spy_read_state)
    monkeypatch.setattr(hooks_mode, "read_state", spy_read_state)

    results: list[tuple[int, str, str]] = []
    errors: list[BaseException] = []
    from safo.cli import main as safo_main

    def worker(offset_seconds: int) -> None:
        try:
            # Call safo.cli.main directly rather than hooksdata.hooks() so concurrent worker threads
            # never race on hooksdata.state_io_cap's global GUARD_TIMEOUT_SECONDS mutation.
            out, err = io.StringIO(), io.StringIO()
            stdin = io.StringIO(json.dumps({"hook_event_name": "SessionStart", "session_id": "session-a"}))
            code = safo_main(
                ["hooks", "probe", "--agents", str(path)],
                env={"HOME": str(_private_home), "PATH": ""},
                out=out,
                err=err,
                now=t0 + dt.timedelta(seconds=offset_seconds),
                stdin=stdin,
            )
            results.append((code, out.getvalue(), err.getvalue()))
        except BaseException as exc:
            errors.append(exc)

    t1 = threading.Thread(target=worker, args=(5,))
    t2 = threading.Thread(target=worker, args=(6,))
    t1.start()
    t2.start()
    t1.join(timeout=5.0)
    t2.join(timeout=5.0)

    assert not errors
    assert len(results) == 2
    assert all(code == 0 for code, _, _ in results)
    assert concurrent_reads == 0
    final = json.loads(state_target.read_text())
    assert final["consecutive_failures"] == 2
    assert final["reachable"] is False
    assert final["last_seen"] == t0.timestamp()


def test_probe_state_updater_counts_overlapping_out_of_order_failure_and_rejects_pre_recovery_stale(
    tmp_path: Path,
) -> None:
    """Overlapping post-last_seen failures count out of order; pre-recovery stale failures are ignored."""
    ep = _endpoint("http://127.0.0.1:9")
    down = Probe(ep.id, ep.url, False, error="ConnectionRefusedError", attempts=1, transient=True)
    path = tmp_path / "probe.json"
    assert safo_hooks.save_state(
        path,
        {
            "ts": 1000.0,
            "reachable": True,
            "last_seen": 1000.0,
            "retries": 0,
            "consecutive_failures": 0,
            "endpoints": [{"general": True, "reachable": True}],
        },
    )

    # Newer overlapping failure writes first (consecutive_failures=1, still reachable under threshold=2).
    assert safo_hooks.save_state(
        path,
        safo_hooks.probe_state_updater([(ep, down)], 1006.0, failure_threshold=2, max_state_age=300),
    )
    mid = safo_hooks.read_state(path)
    assert mid is not None and mid["consecutive_failures"] == 1 and mid["reachable"] is True

    # Stale failure from BEFORE last_seen (995.0 < 1000.0) must be rejected and not count toward post-recovery failures.
    assert not safo_hooks.save_state(
        path,
        safo_hooks.probe_state_updater([(ep, down)], 995.0, failure_threshold=2, max_state_age=300),
    )
    still_mid = safo_hooks.read_state(path)
    assert still_mid is not None and still_mid["consecutive_failures"] == 1 and still_mid["reachable"] is True

    # Slightly earlier overlapping failure AFTER last_seen (1005.0 >= 1000.0) must still be counted and keep ts=1006.0.
    assert safo_hooks.save_state(
        path,
        safo_hooks.probe_state_updater([(ep, down)], 1005.0, failure_threshold=2, max_state_age=300),
    )
    final = safo_hooks.read_state(path)
    assert final is not None
    assert final["ts"] == 1006.0
    assert final["consecutive_failures"] == 2
    assert final["reachable"] is False


def _pid_alive(pid: int) -> bool:
    try:
        state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except OSError:
        return False
    return state != "Z"


def test_run_probe_bounds_combined_ollama_and_runner_duration_inside_probe_wall(
    _private_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Slow-drip Ollama plus a hanging SAFO_RUNNER_STATUS stay inside PROBE_WALL_SECONDS and reap descendants."""
    # Verify production defaults fit runner timeout + 2*grace inside PROBE_WALL_SECONDS with 3s margin under 15s.
    assert (
        safo_hooks.RUNNER_TIMEOUT_SECONDS + 2 * safo_hooks.RUNNER_GRACE_SECONDS
        <= safo_hooks.PROBE_WALL_SECONDS
        < safo_hooks.PROBE_TIMEOUT_SECONDS
    )

    stop = threading.Event()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]

    def drip() -> None:
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                try:
                    conn.recv(4096)
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 500\r\n\r\n{")
                    while not stop.is_set():
                        time.sleep(0.08)
                        conn.sendall(b" ")
                except OSError:
                    pass

    pidfile = tmp_path / "runner-descendant.pid"
    shell = shutil.which("sh")
    assert shell is not None
    command = f"{shell} -c " + shlex.quote(f"sleep 30 & echo $! > {shlex.quote(str(pidfile))}; sleep 30")
    path = agents_file(
        tmp_path / "agents.yaml",
        f"http://127.0.0.1:{port}",
        f"http://127.0.0.1:{port}",
        probe_retries=0,
        probe_retry_delay_seconds=0.0,
    )

    t = threading.Thread(target=drip, daemon=True)
    t.start()
    try:
        monkeypatch.setattr(safo_hooks, "PROBE_WALL_SECONDS", 0.8)
        started = time.monotonic()
        code, out, _ = hooks(
            "probe",
            "--agents",
            str(path),
            home=_private_home,
            env={"PATH": os.environ["PATH"], "SAFO_RUNNER_STATUS": command},
        )
        elapsed = time.monotonic() - started
    finally:
        stop.set()
        srv.close()
        t.join(timeout=1.0)

    assert code == 0
    assert elapsed < 1.6, f"combined run_probe duration {elapsed:.2f}s exceeded bounded wall"
    msg = json.loads(out)["hookSpecificOutput"]["additionalContext"]
    assert "Local LLM: UNREACHABLE" in msg
    assert "Runner: NOT SEEN" in msg
    assert not _pid_alive(int(pidfile.read_text()))


def test_run_probe_runs_ollama_probe_and_runner_status_concurrently(
    _private_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ollama probing and SAFO_RUNNER_STATUS overlap in time rather than stacking sequentially."""
    import safo.modes.hooks as hooks_mode

    script = tmp_path / "slow-ok-runner"
    script.write_text("#!/bin/sh\nsleep 0.35\nexit 0\n")
    script.chmod(0o755)
    path = agents_file(tmp_path / "agents.yaml", "http://127.0.0.1:9", "http://127.0.0.1:9", probe_retries=0)

    def slow_probe(doc: Any) -> list[tuple[Endpoint, Probe]]:
        time.sleep(0.35)
        ep = doc.agent("ollama").endpoints[0]
        return [(ep, Probe(ep.id, ep.url, True, loaded=(A_MODELS[0],)))]

    monkeypatch.setattr(hooks_mode, "probe_all", slow_probe)
    started = time.monotonic()
    code, out, _ = hooks(
        "probe",
        "--agents",
        str(path),
        home=_private_home,
        env={"PATH": os.environ["PATH"], "SAFO_RUNNER_STATUS": str(script)},
    )
    elapsed = time.monotonic() - started
    assert code == 0
    assert elapsed < 0.60, f"probe_all (0.35s) + runner_status (0.35s) ran sequentially ({elapsed:.2f}s)"
    msg = json.loads(out)["hookSpecificOutput"]["additionalContext"]
    assert "Local LLM: REACHABLE." in msg
    assert "Runner: reachable." in msg


def test_runner_status_max_wall_validation_and_bounds() -> None:
    assert safo_hooks.runner_status({}, max_wall=0.0) == safo_hooks.RUNNER_NA
    assert safo_hooks.runner_status({"SAFO_RUNNER_STATUS": "/bin/true"}, max_wall=0.0) == safo_hooks.RUNNER_DOWN
    for bad in (-1.0, True, float("nan"), float("inf")):
        with pytest.raises(ValueError, match="max_wall"):
            safo_hooks.runner_status({"SAFO_RUNNER_STATUS": "/bin/true"}, max_wall=bad)


def test_run_probe_rejected_stale_write_never_announces_previous_reachable(_private_home: Path, tmp_path: Path) -> None:
    """Clock-rollback/stale writes rejected by save_state must fail closed and never echo stale REACHABLE."""
    t0 = dt.datetime(2026, 12, 21, 12, 0, 0, tzinfo=dt.UTC)
    future_ts = (t0 + dt.timedelta(seconds=10)).timestamp()
    older_now = t0 + dt.timedelta(seconds=5)

    # Case 1 (R4-F2): existing state has ts=1010 reachable=True; failed probe at ts=1005 must report UNREACHABLE.
    down_path = agents_file(
        tmp_path / "agents-down.yaml",
        "http://127.0.0.1:9",
        "http://127.0.0.1:9",
        probe_retries=0,
        probe_retry_delay_seconds=0.0,
    )
    down_state = probe_file(_private_home, down_path)
    down_state.parent.mkdir(parents=True, exist_ok=True)
    assert safo_hooks.save_state(
        down_state,
        {
            "ts": future_ts,
            "reachable": True,
            "last_seen": future_ts,
            "retries": 0,
            "consecutive_failures": 0,
            "endpoints": [{"general": True, "reachable": True}],
        },
    )
    code, out, _ = hooks("probe", "--agents", str(down_path), home=_private_home, now=older_now)
    assert code == 0
    msg = json.loads(out)["hookSpecificOutput"]["additionalContext"]
    assert "Local LLM: UNREACHABLE" in msg
    assert "Local LLM: REACHABLE" not in msg
    persisted = json.loads(down_state.read_text())
    assert persisted["ts"] == future_ts

    # Case 2: existing state has ts=1010 reachable=False (or True); rejected reachable probe at ts=1005 reports UNKNOWN.
    with FakeOllama(A_MODELS, A_MODELS).serve() as server:
        up_path = agents_file(
            tmp_path / "agents-up.yaml",
            server.url,
            server.url,
            probe_retries=0,
            probe_retry_delay_seconds=0.0,
        )
        up_state = probe_file(_private_home, up_path)
        for prior_reachable in (False, True):
            up_state.unlink(missing_ok=True)
            assert safo_hooks.save_state(
                up_state,
                {
                    "ts": future_ts,
                    "reachable": prior_reachable,
                    "last_seen": future_ts if prior_reachable else None,
                    "retries": 0,
                    "consecutive_failures": 0 if prior_reachable else 1,
                    "endpoints": [{"general": True, "reachable": prior_reachable}],
                },
            )
            code_u, out_u, _ = hooks("probe", "--agents", str(up_path), home=_private_home, now=older_now)
            assert code_u == 0
            msg_u = json.loads(out_u)["hookSpecificOutput"]["additionalContext"]
            assert "Local LLM: reachability UNKNOWN" in msg_u
            assert "treat it as not seen" in msg_u
            assert "Local LLM: REACHABLE" not in msg_u
            assert json.loads(up_state.read_text())["ts"] == future_ts


def test_cwd_repo_bounds_stalled_isdir_within_remaining_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    """A stalled mount in os.path.isdir(cwd) cannot block cwd_repo past its remaining budget (R5-F1)."""
    release = threading.Event()
    isdir_calls = 0

    def stalled_isdir(path: Any) -> bool:
        nonlocal isdir_calls
        isdir_calls += 1
        release.wait(timeout=5.0)
        return True

    run_calls: list[Any] = []

    def never_run(*args: Any, **kwargs: Any) -> Any:
        run_calls.append((args, kwargs))
        return _fake_completed(0, "https://github.com/acme/widgets.git\n", "")

    monkeypatch.setattr(os.path, "isdir", stalled_isdir)
    try:
        # Budget below MIN_LOOKUP_SECONDS must return None without touching os.path.isdir(cwd).
        assert tracking.cwd_repo(never_run, {"PATH": "/usr/bin"}, "/mnt/stalled", remaining=lambda: 0.0) is None
        assert tracking.cwd_repo(never_run, {"PATH": "/usr/bin"}, "/mnt/stalled", remaining=lambda: 0.25) is None
        assert isdir_calls == 0

        # Budget >= MIN_LOOKUP_SECONDS bounds the stalled os.path.isdir call cleanly and never runs git.
        started = time.monotonic()
        result = tracking.cwd_repo(never_run, {"PATH": "/usr/bin"}, "/mnt/stalled", remaining=lambda: 0.6)
        elapsed = time.monotonic() - started
        assert result is None
        assert elapsed < 1.2, f"cwd_repo blocked {elapsed:.2f}s on stalled os.path.isdir"
        assert isdir_calls == 1
        assert run_calls == []
    finally:
        release.set()


# ---------------------------------------------------------------------------
# 2. Bounded transient retry in safo-wait-ci (safo.ship)
# ---------------------------------------------------------------------------

REPO = "owner/demo"
HEAD = "a" * 40
BASE_TIP = "c" * 40


def _fake_completed(rc_code: int, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(["gh"], rc_code, stdout, stderr)


def _green_pr_view() -> str:
    return json.dumps(
        {
            "state": "OPEN",
            "headRefOid": HEAD,
            "headRefName": "feat/failover",
            "baseRefName": "main",
            "url": f"https://github.com/{REPO}/pull/5",
            "mergeable": "MERGEABLE",
            "mergeStateStatus": "CLEAN",
            "statusCheckRollup": [
                {
                    "__typename": "CheckRun",
                    "name": "CI green",
                    "status": "COMPLETED",
                    "conclusion": "SUCCESS",
                    "detailsUrl": f"https://github.com/{REPO}/actions/runs/100/job/200",
                }
            ],
        }
    )


def _make_wait_ci_runner(
    *,
    view_failures: list[tuple[int, str]],
    commit_pull_failures: list[tuple[int, str]] | None = None,
    timeout_on_first_view: bool = False,
) -> tuple[Any, list[list[str]]]:
    calls: list[list[str]] = []
    view_errors = list(view_failures)
    cp_errors = list(commit_pull_failures or [])
    timed_out = [timeout_on_first_view]

    def run(argv: list[str], **kw: Any) -> Any:
        calls.append(list(argv))
        args = argv[1:]
        if args[:2] == ["pr", "view"]:
            if timed_out[0]:
                timed_out[0] = False
                raise subprocess.TimeoutExpired(argv, kw.get("timeout") or 0)
            if view_errors:
                c, err = view_errors.pop(0)
                return _fake_completed(c, "", err)
            return _fake_completed(0, _green_pr_view(), "")
        if args[:1] == ["api"] and any("/commits/" in a and "/pulls" in a for a in args):
            if cp_errors:
                c, err = cp_errors.pop(0)
                return _fake_completed(c, "", err)
            return _fake_completed(0, json.dumps([{"number": 5, "state": "open", "head": {"sha": HEAD}}]), "")
        if args[:2] == ["api", "-i"] and any("required_status_checks" in a for a in args):
            return _fake_completed(0, "HTTP/2.0 404 Not Found\r\n\r\n{}", "")
        if args[:1] == ["api"] and any(a.endswith("/contents/.github/workflows") for a in args):
            return _fake_completed(0, ".github/workflows/ci.yml\n", "")
        if args[:2] == ["api", "-i"] and any("guard-gate.yml" in a for a in args):
            return _fake_completed(0, "HTTP/2.0 404 Not Found\r\n\r\n{}", "")
        if args[:1] == ["api"] and any("git/ref/heads/" in a for a in args):
            return _fake_completed(0, json.dumps({"ref": "refs/heads/main", "object": {"sha": BASE_TIP}}), "")
        if args[:1] == ["api"] and any("/check-runs" in a for a in args):
            row = {
                "name": "CI green",
                "status": "completed",
                "conclusion": "success",
                "app_id": ship.GATE_APP_ID,
                "details_url": f"https://github.com/{REPO}/actions/runs/100/job/200",
            }
            return _fake_completed(0, json.dumps(row) + "\n", "")
        if args[:1] == ["api"] and any("/actions/runs/100" in a for a in args):
            run_doc = {
                "path": ".github/workflows/ci.yml",
                "head_sha": HEAD,
                "repository": {"full_name": REPO},
                "event": "pull_request",
                "pull_requests": [{"number": 5, "base": {"ref": "main"}}],
                "status": "completed",
                "conclusion": "success",
            }
            return _fake_completed(0, json.dumps(run_doc), "")
        raise AssertionError(f"unexpected gh call: {argv}")

    return run, calls


def _fake_bin(tmp_path: Path) -> dict[str, str]:
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    for name in ("gh", "git"):
        p = bindir / name
        p.write_text("#!/bin/sh\nexit 0\n")
        p.chmod(0o755)
    return {"PATH": str(bindir)}


def test_wait_ci_retries_transient_network_drops_sanitizes_notice_and_recovers(tmp_path: Path) -> None:
    env = _fake_bin(tmp_path)
    out, err = io.StringIO(), io.StringIO()
    slept: list[float] = []
    now = [0.0]

    def sleep(s: float) -> None:
        slept.append(s)
        now[0] += s

    secret_stderr = (
        "Post https://private-corp.internal/graphql?token=ghp_SecretToken123: "
        "read tcp 10.0.0.5:443: connection reset by peer"
    )
    runner, _calls = _make_wait_ci_runner(
        commit_pull_failures=[(1, "dial tcp: lookup api.github.com: temporary failure in name resolution")],
        view_failures=[(1, secret_stderr), (1, "HTTP 502 Bad Gateway")],
    )
    code = ship.wait_ci_main(
        [REPO, HEAD, "--timeout", "120", "--interval", "5"],
        env=env,
        out=out,
        err=err,
        run=runner,
        sleep=sleep,
        clock=lambda: now[0],
    )
    text = out.getvalue()
    assert code == 0, text
    assert f"GREEN {REPO}#5 head={HEAD[:12]}" in text
    assert "NOTICE transient GitHub API error (DNS resolution failure); retrying (1/4)" in text
    assert "NOTICE transient GitHub API error (connection reset); retrying (1/4)" in text
    assert "NOTICE transient GitHub API error (HTTP 5xx); retrying (2/4)" in text
    assert "ghp_SecretToken123" not in text
    assert "private-corp.internal" not in text
    assert "10.0.0.5" not in text
    assert slept == [2.0, 2.0, 4.0]


def test_wait_ci_sustained_network_outage_fails_visibly_after_bounded_retries(tmp_path: Path) -> None:
    env = _fake_bin(tmp_path)
    out, err = io.StringIO(), io.StringIO()
    slept: list[float] = []
    now = [0.0]

    def sleep(s: float) -> None:
        slept.append(s)
        now[0] += s

    runner, calls = _make_wait_ci_runner(
        view_failures=[(1, "error connecting to api.github.com: connection reset by peer")] * 10
    )
    code = ship.wait_ci_main(
        [REPO, "5", "--timeout", "600", "--interval", "5"],
        env=env,
        out=out,
        err=err,
        run=runner,
        sleep=sleep,
        clock=lambda: now[0],
    )
    text = out.getvalue()
    assert code == ship.EXIT_ERROR, text
    assert text.splitlines()[-1].startswith(f"ERROR {REPO}#5")
    assert len(slept) == ship.TRANSIENT_MAX_RETRIES
    assert slept == [2.0, 4.0, 8.0, 15.0]
    assert sum(1 for c in calls if c[1:3] == ["pr", "view"]) == ship.TRANSIENT_MAX_RETRIES + 1


def test_wait_ci_transient_backoff_respects_hard_timeout_deadline(tmp_path: Path) -> None:
    env = _fake_bin(tmp_path)
    out, err = io.StringIO(), io.StringIO()
    slept: list[float] = []
    now = [100.0]

    def sleep(s: float) -> None:
        slept.append(s)
        now[0] += s

    runner, _calls = _make_wait_ci_runner(view_failures=[(1, "TLS handshake timeout")] * 10)
    code = ship.wait_ci_main(
        [REPO, "5", "--timeout", "5", "--interval", "5"],
        env=env,
        out=out,
        err=err,
        run=runner,
        sleep=sleep,
        clock=lambda: now[0],
    )
    text = out.getvalue()
    assert code == ship.EXIT_TIMEOUT, text
    assert text.splitlines()[-1].startswith(f"TIMEOUT {REPO}#5")
    assert sum(slept) == pytest.approx(5.0)
    assert now[0] == pytest.approx(105.0)


@pytest.mark.parametrize(
    "stderr",
    [
        "gh: Bad credentials (HTTP 401)",
        "gh: Resource not accessible by integration (HTTP 403)",
        "gh: Not Found (HTTP 404) connection reset in body",
        "GraphQL: Could not resolve to a PullRequest with the number of 5",
    ],
)
def test_wait_ci_never_retries_client_or_auth_errors(tmp_path: Path, stderr: str) -> None:
    env = _fake_bin(tmp_path)
    out, err = io.StringIO(), io.StringIO()
    slept: list[float] = []
    runner, calls = _make_wait_ci_runner(view_failures=[(1, stderr)])
    code = ship.wait_ci_main(
        [REPO, "5", "--timeout", "120"],
        env=env,
        out=out,
        err=err,
        run=runner,
        sleep=slept.append,
        clock=lambda: 0.0,
    )
    assert code == ship.EXIT_ERROR
    assert slept == []
    assert sum(1 for c in calls if c[1:3] == ["pr", "view"]) == 1


def test_wait_ci_retries_single_call_timeout_within_overall_budget(tmp_path: Path) -> None:
    env = _fake_bin(tmp_path)
    out, err = io.StringIO(), io.StringIO()
    slept: list[float] = []
    now = [0.0]

    def sleep(s: float) -> None:
        slept.append(s)
        now[0] += s

    runner, _calls = _make_wait_ci_runner(view_failures=[], timeout_on_first_view=True)
    code = ship.wait_ci_main(
        [REPO, "5", "--timeout", "120"],
        env=env,
        out=out,
        err=err,
        run=runner,
        sleep=sleep,
        clock=lambda: now[0],
    )
    assert code == 0
    assert "API call timed out" in out.getvalue()
    assert slept == [2.0]


def test_ship_never_retries_non_idempotent_merge_on_connection_reset(tmp_path: Path) -> None:
    env = _fake_bin(tmp_path)
    out = io.StringIO()
    calls: list[list[str]] = []

    def run(argv: list[str], **kw: Any) -> Any:
        calls.append(list(argv))
        if argv[1:3] == ["pr", "merge"]:
            return _fake_completed(1, "", "connection reset by peer")
        if argv[1:3] == ["pr", "view"]:
            return _fake_completed(0, _green_pr_view(), "")
        raise AssertionError(f"unexpected call: {argv}")

    gh = ship.Gh(f"{env['PATH']}/gh", f"{env['PATH']}/git", env, run, str(tmp_path))
    watcher = ship.Watcher(
        gh, out, timeout=60.0, interval=5.0, max_polls=5, method="squash", delete_branch=False, sleep=lambda _s: None
    )
    res = watcher.merge(REPO, 5, HEAD)
    assert res.code == ship.EXIT_MERGE_REFUSED
    assert sum(1 for c in calls if c[1:3] == ["pr", "merge"]) == 1


def test_wait_ci_is_read_only_and_never_reruns_cancelled_jobs(tmp_path: Path) -> None:
    env = _fake_bin(tmp_path)
    out, err = io.StringIO(), io.StringIO()
    calls: list[list[str]] = []

    cancelled_view = json.dumps(
        {
            "state": "OPEN",
            "headRefOid": HEAD,
            "headRefName": "feat/failover",
            "baseRefName": "main",
            "url": f"https://github.com/{REPO}/pull/5",
            "mergeable": "MERGEABLE",
            "mergeStateStatus": "CLEAN",
            "statusCheckRollup": [
                {
                    "__typename": "CheckRun",
                    "name": "CI green",
                    "status": "COMPLETED",
                    "conclusion": "CANCELLED",
                    "detailsUrl": f"https://github.com/{REPO}/actions/runs/100/job/200",
                }
            ],
        }
    )

    def run(argv: list[str], **kw: Any) -> Any:
        calls.append(list(argv))
        args = argv[1:]
        if args[:2] == ["pr", "view"]:
            return _fake_completed(0, cancelled_view, "")
        if args[:2] == ["api", "-i"] and any("required_status_checks" in a for a in args):
            return _fake_completed(0, "HTTP/2.0 404 Not Found\r\n\r\n{}", "")
        if args[:1] == ["api"] and any(a.endswith("/contents/.github/workflows") for a in args):
            return _fake_completed(0, ".github/workflows/ci.yml\n", "")
        if args[:2] == ["api", "-i"] and any("guard-gate.yml" in a for a in args):
            return _fake_completed(0, "HTTP/2.0 404 Not Found\r\n\r\n{}", "")
        if args[:1] == ["api"] and any("git/ref/heads/" in a for a in args):
            return _fake_completed(0, json.dumps({"ref": "refs/heads/main", "object": {"sha": BASE_TIP}}), "")
        raise AssertionError(f"unexpected mutating or extra gh call in read-only wait_ci: {argv}")

    code = ship.wait_ci_main(
        [REPO, "5", "--timeout", "60"],
        env=env,
        out=out,
        err=err,
        run=run,
        sleep=lambda _s: None,
        clock=lambda: 0.0,
    )
    assert code == ship.EXIT_CI_FAILED
    assert "CI-FAILED" in out.getvalue() and "CANCELLED" in out.getvalue()
    assert not any(c[1:3] == ["run", "rerun"] for c in calls)


def test_wait_ci_exhausted_transient_error_redacts_credential_bearing_stderr(tmp_path: Path) -> None:
    env = _fake_bin(tmp_path)
    out, err = io.StringIO(), io.StringIO()
    slept: list[float] = []
    now = [0.0]

    def sleep(s: float) -> None:
        slept.append(s)
        now[0] += s

    secret_stderr = (
        "Post https://user:ghp_SecretToken999@private.internal/graphql: "
        "read tcp 10.20.30.40:443: connection reset by peer"
    )
    runner, _calls = _make_wait_ci_runner(view_failures=[(1, secret_stderr)] * 10)
    code = ship.wait_ci_main(
        [REPO, "5", "--timeout", "600"],
        env=env,
        out=out,
        err=err,
        run=runner,
        sleep=sleep,
        clock=lambda: now[0],
    )
    text = out.getvalue() + err.getvalue()
    assert code == ship.EXIT_ERROR
    assert "connection reset" in text
    assert "ghp_SecretToken999" not in text
    assert "private.internal" not in text
    assert "10.20.30.40" not in text


def test_wait_ci_retries_transient_gate_run_5xx_even_with_single_poll(tmp_path: Path) -> None:
    env = _fake_bin(tmp_path)
    out, err = io.StringIO(), io.StringIO()
    slept: list[float] = []
    now = [0.0]
    gate_run_calls = 0

    def sleep(s: float) -> None:
        slept.append(s)
        now[0] += s

    base_runner, _calls = _make_wait_ci_runner(view_failures=[])

    def run(argv: list[str], **kw: Any) -> Any:
        nonlocal gate_run_calls
        if argv[1:2] == ["api"] and any("/actions/runs/100" in a for a in argv[1:]):
            gate_run_calls += 1
            if gate_run_calls == 1:
                return _fake_completed(1, "", "HTTP 502 Bad Gateway")
        return base_runner(argv, **kw)

    code = ship.wait_ci_main(
        [REPO, "5", "--timeout", "120", "--max-polls", "1"],
        env=env,
        out=out,
        err=err,
        run=run,
        sleep=sleep,
        clock=lambda: now[0],
    )
    text = out.getvalue()
    assert code == 0, text
    assert f"GREEN {REPO}#5 head={HEAD[:12]}" in text
    assert "NOTICE transient GitHub API error (HTTP 5xx); retrying (1/4)" in text
    assert gate_run_calls == 2
    assert slept == [2.0]


# ---------------------------------------------------------------------------
# 3. Bounded single-retry grace in remote offload preflight (safo.heavy & safo.runner_check)
# ---------------------------------------------------------------------------

FLAKY_RA_REMOTE = """#!/bin/sh
python3 - "$@" <<'PY'
import json, os, sys
log_path = os.environ["FAKE_LOG"]
with open(log_path, "a", encoding="utf-8") as f:
    f.write(json.dumps({"argv": sys.argv[1:]}) + "\\n")
PY
for a in "$@"; do
  if [ "$a" = "--probe" ]; then echo "backend=laptop state=ready"; exit 0; fi
  if [ "$a" = "--plan" ]; then echo "PLAN would send"; exit 0; fi
done
if printf '%s\\n' "$@" | grep -qx safo-probe; then
  count=$(python3 - <<'PY'
import os
p = os.environ["PROBE_COUNTER"]
n = int(open(p).read()) if os.path.exists(p) else 0
n += 1
open(p, "w").write(str(n))
print(n)
PY
  )
  fail_times="${PROBE_FAIL_TIMES:-0}"
  if [ "$count" -le "$fail_times" ]; then
    echo "ssh: connection reset by peer" >&2
    exit "${PROBE_FAIL_RC:-255}"
  fi
  for t in "$@"; do
    case "$t" in
      git|bash|sh|python3|gh|node|ssh-keygen) echo "safo-probe ok $t";;
      curl|jq|rsync|unshare|nft|systemd-analyze|docker) echo "safo-probe missing $t";;
    esac
  done
  exit 0
fi
echo "remote test suite ok"
exit 0
"""


def _git_local(cwd: Path, *args: str) -> str:
    env = {
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.com",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.com",
        "PATH": os.environ["PATH"],
        "HOME": os.environ["HOME"],
    }
    done = subprocess.run(  # noqa: S603 - fixed argv in a test helper, no shell
        ["git", "-C", str(cwd), *args],  # noqa: S607 - git from PATH, as in other test helpers
        capture_output=True,
        text=True,
        check=True,
        env=env,
    )
    return done.stdout.strip()


def _setup_heavy_rig(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, extra_cfg: str = ""
) -> tuple[Path, Path, Path]:
    (home / ".local" / "share" / "safo-dev" / "agents").mkdir(parents=True, exist_ok=True)
    monkeypatch.delenv("SAFO_HEAVY_CONFIG", raising=False)
    repo = home / "work" / "repo"
    repo.mkdir(parents=True)
    _git_local(repo, "init", "-q", "-b", "main")
    (repo / "a.txt").write_text("one\n")
    _git_local(repo, "add", "a.txt")
    _git_local(repo, "commit", "-q", "-m", "one")

    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    script = bindir / "ra-remote"
    script.write_text(FLAKY_RA_REMOTE)
    script.chmod(0o755)
    log = tmp_path / "calls.jsonl"
    counter = tmp_path / "probe-count.txt"
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("FAKE_LOG", str(log))
    monkeypatch.setenv("PROBE_COUNTER", str(counter))

    cfg_path = home / "heavy.yaml"
    cfg_path.write_text(
        "version: 1\n"
        "heavy_work:\n"
        "  enabled: true\n"
        "  target: runner-ra-remote\n"
        f"{extra_cfg}"
        '  limits: {timeout_seconds: 900, cpus: 4, memory: 16g, python: "3.12", no_deps: true}\n'
        "  ra_remote: {host: secret-runner-alias, key: /keys/secret_ed25519, user: secretci}\n"
    )
    return repo, cfg_path, log


def test_heavy_preflight_recovers_after_single_transient_ssh_reset(
    _private_home: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo, cfg, log = _setup_heavy_rig(
        _private_home, tmp_path, monkeypatch, extra_cfg="  preflight_retries: 1\n  preflight_retry_delay_seconds: 0\n"
    )
    monkeypatch.setenv("PROBE_FAIL_TIMES", "1")
    monkeypatch.setenv("PROBE_FAIL_RC", "255")

    code = heavy.main(["--config", str(cfg), str(repo), "--", "true"])
    cap = capsys.readouterr()
    assert code == 0, cap.out + cap.err
    assert "retrying (1/1)" in cap.err
    assert "every required tool is present" in cap.out
    assert "remote test suite ok" in cap.out
    assert "secret-runner-alias" not in cap.out + cap.err
    assert "secret_ed25519" not in cap.out + cap.err
    assert "secretci" not in cap.out + cap.err
    rows = [json.loads(line) for line in log.read_text().splitlines()]
    probe_rows = [r for r in rows if "safo-probe" in r["argv"]]
    assert len(probe_rows) == 2


def test_heavy_preflight_sustained_unreachable_stops_after_retry_and_offers_local_fallback(
    _private_home: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo, cfg, log = _setup_heavy_rig(
        _private_home, tmp_path, monkeypatch, extra_cfg="  preflight_retries: 1\n  preflight_retry_delay_seconds: 0\n"
    )
    monkeypatch.setenv("PROBE_FAIL_TIMES", "5")
    monkeypatch.setenv("PROBE_FAIL_RC", "255")

    code = heavy.main(["--config", str(cfg), str(repo), "--", "true"])
    cap = capsys.readouterr()
    assert code == heavy.EXIT_UNAVAILABLE
    assert "retrying (1/1)" in cap.err
    assert "unavailable: unreachable" in cap.err
    assert "--local" in cap.err
    assert "remote test suite ok" not in cap.out
    rows = [json.loads(line) for line in log.read_text().splitlines()]
    probe_rows = [r for r in rows if "safo-probe" in r["argv"]]
    run_rows = [
        r for r in rows if "safo-probe" not in r["argv"] and "--plan" not in r["argv"] and "--probe" not in r["argv"]
    ]
    assert len(probe_rows) == 2
    assert run_rows == []


def test_heavy_preflight_never_retries_busy_runner(
    _private_home: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo, cfg, log = _setup_heavy_rig(
        _private_home, tmp_path, monkeypatch, extra_cfg="  preflight_retries: 2\n  preflight_retry_delay_seconds: 0\n"
    )
    monkeypatch.setenv("PROBE_FAIL_TIMES", "5")
    monkeypatch.setenv("PROBE_FAIL_RC", "75")

    code = heavy.main(["--config", str(cfg), str(repo), "--", "true"])
    cap = capsys.readouterr()
    assert code == heavy.EXIT_UNAVAILABLE
    assert "busy" in cap.err
    assert "retrying" not in cap.err
    rows = [json.loads(line) for line in log.read_text().splitlines()]
    assert len([r for r in rows if "safo-probe" in r["argv"]]) == 1


def test_heavy_check_mode_recovers_after_single_transient_ssh_reset(
    _private_home: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo, cfg, _log = _setup_heavy_rig(
        _private_home, tmp_path, monkeypatch, extra_cfg="  preflight_retries: 1\n  preflight_retry_delay_seconds: 0\n"
    )
    monkeypatch.setenv("PROBE_FAIL_TIMES", "1")
    monkeypatch.setenv("PROBE_FAIL_RC", "255")

    code = heavy.main(["--config", str(cfg), "--check", str(repo)])
    cap = capsys.readouterr()
    assert code == 0, cap.out + cap.err
    assert "outcome=ok" in cap.out
    assert "retrying (1/1)" in cap.err


@pytest.mark.parametrize(
    "snippet",
    [
        "preflight_retries: -1",
        "preflight_retries: 4",
        "preflight_retries: true",
        "preflight_retry_delay_seconds: -0.1",
        "preflight_retry_delay_seconds: 11",
        "preflight_retry_delay_seconds: .nan",
        "preflight_retry_delay_seconds: false",
    ],
)
def test_heavy_config_rejects_invalid_preflight_retry_values(snippet: str) -> None:
    body = f"version: 1\nheavy_work:\n  {snippet}\n"
    with pytest.raises(ConfigError):
        heavy.parse_config(_safe_load(body, "heavy.yaml"), "heavy.yaml")


def _public_repo(tmp_path: Path) -> tuple[Path, dict[str, str], str]:
    repo = tmp_path / "pub"
    repo.mkdir()
    _git_local(repo, "init", "-q", "-b", "main")
    _git_local(repo, "remote", "add", "origin", "https://github.com/ChiefGyk3D/demo.git")
    (repo / "x.py").write_text("x = 1\n")
    _git_local(repo, "add", "x.py")
    _git_local(repo, "commit", "-q", "-m", "init")
    sha = _git_local(repo, "rev-parse", "HEAD")
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path)}
    return repo, env, sha


@pytest.mark.parametrize("klass", ["network", "timeout"])
def test_runner_check_published_recovers_after_single_transient_ls_remote_drop(tmp_path: Path, klass: str) -> None:
    repo, env, sha = _public_repo(tmp_path)
    attempts = 0
    slept: list[float] = []

    def flaky(url: str) -> list[str]:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise rc.ProofError(klass)
        return [sha]

    refusal = rc._published(repo, env, ls_remote=flaky, retries=1, retry_delay=0.5, sleep=slept.append)
    assert refusal == ""
    assert attempts == 2
    assert slept == [0.5]


def test_runner_check_published_sustained_network_failure_fails_closed_after_retry(tmp_path: Path) -> None:
    repo, env, _sha = _public_repo(tmp_path)
    attempts = 0
    slept: list[float] = []

    def always_fail(url: str) -> list[str]:
        nonlocal attempts
        attempts += 1
        raise rc.ProofError("network")

    refusal = rc._published(repo, env, ls_remote=always_fail, retries=1, retry_delay=0.5, sleep=slept.append)
    assert refusal == "keep local: cannot tell: could not verify that HEAD is published (network)"
    assert attempts == 2
    assert slept == [0.5]


def test_runner_check_published_never_retries_unparseable_listing(tmp_path: Path) -> None:
    repo, env, _sha = _public_repo(tmp_path)
    attempts = 0
    slept: list[float] = []

    def bad(url: str) -> list[str]:
        nonlocal attempts
        attempts += 1
        raise rc.ProofError("unparseable")

    refusal = rc._published(repo, env, ls_remote=bad, retries=2, retry_delay=0.5, sleep=slept.append)
    assert refusal == "keep local: cannot tell: could not verify that HEAD is published (unparseable)"
    assert attempts == 1
    assert slept == []


def test_set_probe_helper_still_compatible_with_new_probe_state_fields(_private_home: Path) -> None:
    """Older probe files without last_seen/retries/consecutive_failures stay readable and upgrade cleanly."""
    set_probe(_private_home, reachable=True, age=0)
    agents = agents_file(_private_home / "agents.yaml")
    set_probe(_private_home, reachable=True, age=0, agents=agents)
    state = safo_hooks.read_state(probe_file(_private_home, agents))
    assert state is not None and state["reachable"] is True
    ep = _endpoint("http://127.0.0.1:9")
    down = Probe(ep.id, ep.url, False, error="URLError", attempts=2, transient=True)
    nxt = safo_hooks.probe_state(
        [(ep, down)], state["ts"] + 10.0, previous=state, failure_threshold=2, max_state_age=300
    )
    assert nxt["reachable"] is True
    assert nxt["last_seen"] == state["ts"]
    assert nxt["consecutive_failures"] == 1
    assert nxt["retries"] == 1
