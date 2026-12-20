# SPDX-License-Identifier: Apache-2.0
"""Paid overflow with a fixed, nonrenewing budget in integer microdollars."""

from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import http.client
import json
import os
import re
import secrets
import selectors
import socket
import ssl
import stat
import subprocess
import time
import warnings
from collections.abc import Callable, Iterator, Mapping
from concurrent.futures import Future
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from pathlib import Path
from threading import Semaphore, Thread, Timer
from typing import Any
from urllib.parse import urlsplit

from safo import bounded, draftscan, gemini, trust
from safo.guardlog import bounded_read, file_lock, write_text
from safo.multipool import BalanceDecision, verify_subq_decision

_COUNTERS = ("completed_requests", "prompt_tokens", "completion_tokens")
_MAX_COUNT = (1 << 63) - 1
_MAX_HISTORY = 256
_MAX_SECRET_BYTES = 1024
_MAX_INFLIGHT_CONNECTS = 4
_CONNECT_SLOTS = Semaphore(_MAX_INFLIGHT_CONNECTS)
_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
_OUTCOMES = frozenset({"settled", "released", "frozen"})
_META_KEYS = frozenset({"model", "request_sha256", "reserved_microdollars", "reserved_at"})
_HISTORY_KEYS = frozenset(
    {
        "reservation_id",
        "model",
        "request_sha256",
        "reserved_microdollars",
        "actual_microdollars",
        "outcome",
        "prompt_tokens",
        "completion_tokens",
        "reserved_at",
        "settled_at",
    }
)


def _utc_now() -> str:
    return dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _valid_model_field(value: object) -> bool:
    return type(value) is str and (value == "" or bool(gemini.MODEL_NAME.fullmatch(value)))


def _valid_digest_field(value: object) -> bool:
    return type(value) is str and (value == "" or bool(gemini.PROMPT_DIGEST.fullmatch(value)))


def _valid_ts(value: object, *, allow_empty: bool = False) -> bool:
    return type(value) is str and ((allow_empty and value == "") or bool(_TS_RE.fullmatch(value)))


class OverflowDenied(Exception):
    """A paid request cannot proceed safely."""


@dataclass
class _Balance:
    cap: int
    spent: int
    pending: dict[str, int]
    frozen: bool
    completed_requests: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    pending_meta: dict[str, dict[str, Any]] = field(default_factory=dict)
    history: list[dict[str, Any]] = field(default_factory=list)

    @property
    def used(self) -> int:
        return self.spent + sum(self.pending.values())


def _money(value: object, minimum: int = 0) -> bool:
    return type(value) is int and value >= minimum


class BudgetLedger:
    """One budget per path. Unsettled calls stay charged across restarts."""

    def __init__(self, path: Path, cap: int) -> None:
        if not _money(cap, 5_000_000) or cap > 10_000_000:
            raise OverflowDenied("budget must be 5 to 10 dollars in integer microdollars")
        self.path = path.absolute()
        self.cap = cap
        with self._locked(initialize=True):
            pass

    @contextmanager
    def _locked(self, *, initialize: bool = False) -> Iterator[tuple[_Balance, bool]]:
        marker = self.path.with_name(self.path.name + ".initialized")
        try:
            with file_lock(self.path.with_name(self.path.name + ".lock")):
                # Write the marker first. Even an interrupted initialization must
                # never turn missing state into a fresh allowance on restart.
                try:
                    recorded = bounded_read(marker, 32)
                except FileNotFoundError:
                    if not initialize or os.path.lexists(self.path):
                        raise OverflowDenied("missing budget marker") from None
                    write_text(marker, str(self.cap))
                    self._save(_Balance(self.cap, 0, {}, False))
                else:
                    if recorded != str(self.cap).encode():
                        raise OverflowDenied("invalid or changed budget")
                yield self._read()
        except (OSError, ValueError):
            raise OverflowDenied("budget ledger unavailable or malformed") from None

    def _read(self) -> tuple[_Balance, bool]:
        info = self.path.lstat()
        if info.st_uid != os.geteuid() or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600:
            raise OverflowDenied("unsafe budget ledger")
        data = bounded.loads(bounded_read(self.path))
        is_legacy = False
        # Older ledgers lack usage counters or reconciliation records. Reject partial upgrades.
        if isinstance(data, dict) and data.keys() == {"cap", "spent", "pending", "frozen"}:
            data.update(dict.fromkeys(_COUNTERS, 0))
            data["pending_meta"] = self._legacy_pending_meta(data.get("pending"))
            data["history"] = []
            is_legacy = True
        elif isinstance(data, dict) and data.keys() == {"cap", "spent", "pending", "frozen", *_COUNTERS}:
            data["pending_meta"] = self._legacy_pending_meta(data.get("pending"))
            data["history"] = []
            is_legacy = True
        if (
            not isinstance(data, dict)
            or data.keys() != {"cap", "spent", "pending", "frozen", *_COUNTERS, "pending_meta", "history"}
            or any(type(data[k]) is not int or not 0 <= data[k] <= _MAX_COUNT for k in _COUNTERS)
            or not _money(data["cap"])
            or data["cap"] != self.cap
            or not _money(data["spent"])
            or type(data["frozen"]) is not bool
            or not isinstance(data["pending"], dict)
            or any(
                not isinstance(key, str) or not _HEX32_RE.fullmatch(key) or not _money(amount, 1) or amount > self.cap
                for key, amount in data["pending"].items()
            )
            or not self._valid_pending_meta(data["pending_meta"], data["pending"])
            or not self._valid_history(data["history"])
        ):
            raise OverflowDenied("invalid budget ledger")
        balance = _Balance(**data)
        if not balance.frozen and balance.used > self.cap:
            raise OverflowDenied("inconsistent budget ledger")
        return balance, is_legacy

    @staticmethod
    def _legacy_pending_meta(pending: object) -> dict[str, dict[str, Any]]:
        if not isinstance(pending, dict):
            return {}
        return {
            key: {
                "model": "",
                "request_sha256": "",
                "reserved_microdollars": amount,
                "reserved_at": "1970-01-01T00:00:00Z",
            }
            for key, amount in pending.items()
            if isinstance(key, str) and _HEX32_RE.fullmatch(key) and _money(amount, 1)
        }

    def _valid_pending_meta(self, meta: object, pending: Mapping[str, int]) -> bool:
        if not isinstance(meta, dict) or meta.keys() != pending.keys():
            return False
        for key, entry in meta.items():
            if (
                not isinstance(key, str)
                or not isinstance(entry, dict)
                or entry.keys() != _META_KEYS
                or not _valid_model_field(entry["model"])
                or not _valid_digest_field(entry["request_sha256"])
                or not _money(entry["reserved_microdollars"], 1)
                or entry["reserved_microdollars"] != pending[key]
                or not _valid_ts(entry["reserved_at"])
            ):
                return False
        return True

    def _valid_history(self, history: object) -> bool:
        if not isinstance(history, list) or len(history) > _MAX_HISTORY:
            return False
        for entry in history:
            if (
                not isinstance(entry, dict)
                or entry.keys() != _HISTORY_KEYS
                or not isinstance(entry["reservation_id"], str)
                or not _HEX32_RE.fullmatch(entry["reservation_id"])
                or not _valid_model_field(entry["model"])
                or not _valid_digest_field(entry["request_sha256"])
                or not _money(entry["reserved_microdollars"], 1)
                or entry["reserved_microdollars"] > self.cap
                or not _money(entry["actual_microdollars"])
                or type(entry["outcome"]) is not str
                or entry["outcome"] not in _OUTCOMES
                or type(entry["prompt_tokens"]) is not int
                or not 0 <= entry["prompt_tokens"] <= _MAX_COUNT
                or type(entry["completion_tokens"]) is not int
                or not 0 <= entry["completion_tokens"] <= _MAX_COUNT
                or not _valid_ts(entry["reserved_at"], allow_empty=True)
                or not _valid_ts(entry["settled_at"])
            ):
                return False
        return True

    def _save(self, balance: _Balance, *, allow_legacy_compact: bool = False) -> None:
        text = json.dumps(asdict(balance))
        if len(text) > bounded.MAX_BYTES and allow_legacy_compact:
            # Allow oversized legacy ledgers to drain via settlement until full metadata fits.
            compact_v2 = {
                "cap": balance.cap,
                "spent": balance.spent,
                "pending": balance.pending,
                "frozen": balance.frozen,
                "completed_requests": balance.completed_requests,
                "prompt_tokens": balance.prompt_tokens,
                "completion_tokens": balance.completion_tokens,
            }
            text = json.dumps(compact_v2)
            if len(text) > bounded.MAX_BYTES:
                compact_v1 = {
                    "cap": balance.cap,
                    "spent": balance.spent,
                    "pending": balance.pending,
                    "frozen": balance.frozen,
                }
                text = json.dumps(compact_v1)
        if len(text) > bounded.MAX_BYTES:
            raise OverflowDenied("budget ledger full")
        write_text(self.path, text)

    def used(self) -> int:
        with self._locked() as (balance, _):
            return balance.used

    def reserve(self, amount: int, *, model: str = "", request_sha256: str = "") -> str:
        if not _money(amount, 1):
            raise OverflowDenied("reservation must be positive integer microdollars")
        if not _valid_model_field(model) or not _valid_digest_field(request_sha256):
            raise OverflowDenied("invalid reservation metadata")
        with self._locked() as (balance, _):
            before = balance.used
            if balance.frozen or before + amount > self.cap:
                raise OverflowDenied("overflow budget frozen or exhausted")
            reservation = secrets.token_hex(16)
            if reservation in balance.pending:
                raise OverflowDenied("duplicate reservation")
            # A warning promoted to an exception must abort before committing.
            for threshold in (50, 80, 100):
                if before * 100 < self.cap * threshold <= (before + amount) * 100:
                    warnings.warn(f"overflow budget reached {threshold}% including reservations", stacklevel=2)
            balance.pending[reservation] = amount
            balance.pending_meta[reservation] = {
                "model": model,
                "request_sha256": request_sha256,
                "reserved_microdollars": amount,
                "reserved_at": _utc_now(),
            }
            self._save(balance)
        return reservation

    def settle(self, reservation: str, actual: int, *, usage: tuple[int, int] | None = None) -> None:
        """Zero cost without reported usage releases an unexecuted request."""
        if not _money(actual) or not isinstance(reservation, str):
            raise OverflowDenied("invalid settlement")
        prompt, completion = (0, 0) if usage is None else usage
        if (
            type(prompt) is not int
            or not 0 <= prompt <= _MAX_COUNT
            or type(completion) is not int
            or not 0 <= completion <= _MAX_COUNT
        ):
            raise OverflowDenied("invalid settlement usage")
        with self._locked() as (balance, is_legacy):
            if reservation not in balance.pending:
                raise OverflowDenied("unknown or already settled reservation")
            reserved = balance.pending.pop(reservation)
            meta = balance.pending_meta.pop(reservation, None)
            balance.spent += actual
            if actual or usage is not None:
                balance.completed_requests += 1
                balance.prompt_tokens += prompt
                balance.completion_tokens += completion
                if max(balance.completed_requests, balance.prompt_tokens, balance.completion_tokens) > _MAX_COUNT:
                    raise OverflowDenied("budget counter overflow, reservation retained")
            if actual > reserved:
                balance.frozen = True
                outcome = "frozen"
            elif actual == 0 and usage is None:
                outcome = "released"
            else:
                outcome = "settled"
            balance.history.append(
                {
                    "reservation_id": reservation,
                    "model": meta["model"] if meta is not None else "",
                    "request_sha256": meta["request_sha256"] if meta is not None else "",
                    "reserved_microdollars": reserved,
                    "actual_microdollars": actual,
                    "outcome": outcome,
                    "prompt_tokens": prompt,
                    "completion_tokens": completion,
                    "reserved_at": meta["reserved_at"] if meta is not None else "",
                    "settled_at": _utc_now(),
                }
            )
            if len(balance.history) > _MAX_HISTORY:
                del balance.history[: len(balance.history) - _MAX_HISTORY]
            self._save(balance, allow_legacy_compact=is_legacy)
            if actual > reserved:
                raise OverflowDenied("actual cost exceeded reservation, budget frozen")


@dataclass(frozen=True, slots=True)
class SubQConfig:
    enabled: bool = False
    prepaid_cap_microdollars: int = 5_000_000
    base_url: str = field(default="https://api.subq.ai/v1", init=False)
    allowed_models: tuple[str, ...] = field(default=("subq-savant-1.4",), init=False)
    doppler_project: str = field(default="ai-keys", init=False)
    doppler_config: str = field(default="dev", init=False)
    secret_name: str = field(default="SUBQ_API_KEY", init=False)
    sensitivity_policy: str = field(default="public-only", init=False)
    security_tier_forbidden: bool = field(default=True, init=False)
    max_response_bytes: int = field(default=1_048_576, init=False)

    def __post_init__(self) -> None:
        cap = self.prepaid_cap_microdollars
        if type(self.enabled) is not bool or type(cap) is not int or not 5_000_000 <= cap <= 10_000_000:
            raise OverflowDenied("Invalid SubQ configuration")


@dataclass(frozen=True, slots=True)
class SubQRequest:
    task_class: str
    sensitivity: str
    model: str
    prompt: str = field(repr=False)
    max_tokens: int
    max_microdollars: int
    sources: tuple[str, ...] = field(repr=False)


@dataclass(frozen=True, slots=True)
class Approval:
    provider: str
    model: str
    request_sha256: str
    max_microdollars: int


def _screen(req: SubQRequest, terms_path: Path) -> bytes:
    body = json.dumps(
        {
            "model": req.model,
            "messages": [{"role": "user", "content": req.prompt}],
            "max_tokens": req.max_tokens,
            "stream": False,
        },
        ensure_ascii=False,
        separators=(",", ":"),
    )
    payload = body.encode("utf-8")
    if len(payload) > gemini.MAX_PROMPT_BYTES:
        raise OverflowDenied("SubQ request too large")
    terms = gemini.load_private_terms("default", terms_path)
    texts = [req.prompt, body]
    if (
        not terms
        or any(gemini.has_secret_shape(t) or draftscan.count_secrets(t) for t in texts)
        or re.search(r"(?i)(?:\b|_)(?:api[_-]?key|password|secret|token)\s*[:=]\s*\S", req.prompt)
        or gemini.private_term_hit(terms, texts) is not False
    ):
        raise OverflowDenied("SubQ privacy check refused")
    return payload


def _doppler(cfg: SubQConfig) -> str:
    exe = trust.trusted_executable("doppler")
    if not exe:
        raise OverflowDenied("Doppler unavailable")
    env = {k: os.environ[k] for k in ("HOME", "XDG_CONFIG_HOME", "DOPPLER_TOKEN") if k in os.environ}
    env["PATH"] = os.pathsep.join(trust.SYSTEM_EXECUTABLE_DIRS)
    deadline = time.monotonic() + gemini.SECRET_TOOL_TIMEOUT
    proc = subprocess.Popen(  # noqa: S603 - verified system executable, fixed secret coordinates
        [
            exe,
            "secrets",
            "get",
            cfg.secret_name,
            "--plain",
            "--project",
            cfg.doppler_project,
            "--config",
            cfg.doppler_config,
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=env,
    )
    stdout = proc.stdout
    if stdout is None:
        with contextlib.suppress(OSError):
            proc.kill()
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            proc.wait(timeout=2.0)
        raise OverflowDenied("Doppler unavailable")
    raw = bytearray()
    try:
        os.set_blocking(stdout.fileno(), False)
        with selectors.DefaultSelector() as selector:
            selector.register(stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise OverflowDenied("Doppler read timed out")
                if not selector.select(timeout=remaining):
                    raise OverflowDenied("Doppler read timed out")
                try:
                    chunk = os.read(stdout.fileno(), _MAX_SECRET_BYTES + 1 - len(raw))
                except BlockingIOError:
                    continue
                if not chunk:
                    break
                raw.extend(chunk)
                if len(raw) > _MAX_SECRET_BYTES:
                    raise OverflowDenied("Doppler output too large")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise OverflowDenied("Doppler read timed out")
        try:
            returncode = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            raise OverflowDenied("Doppler read timed out") from None
    except BaseException:
        with contextlib.suppress(OSError):
            proc.kill()
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            proc.wait(timeout=2.0)
        raise
    finally:
        with contextlib.suppress(OSError):
            stdout.close()
    try:
        key = bytes(raw).decode("ascii").rstrip("\n")
    except UnicodeDecodeError:
        raise OverflowDenied("Doppler read refused") from None
    if returncode or not gemini.PLAIN_KEY.fullmatch(key):
        raise OverflowDenied("Doppler read refused")
    return key


_TIMEOUT_SECONDS = 30.0

# Published text rates, input/output microdollars per million tokens.
# Use regular uncached rates even during temporary promotions.
_RATES = {"subq-savant-1.4": (100_000, 500_000)}


def _cost(model: str, prompt: int, completion: int) -> int:
    rates = _RATES.get(model)
    if rates is None:
        raise OverflowDenied("Unpriced SubQ model")
    return (prompt * rates[0] + completion * rates[1] + 999_999) // 1_000_000


@dataclass(frozen=True)
class _Reply:
    content: str = field(repr=False)
    usage: tuple[int, int] | None = None


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("SubQ deadline exceeded")
    return remaining


def _connect(connection: http.client.HTTPSConnection, deadline: float) -> None:
    # DNS resolution can outlast a socket timeout. Cap concurrent connect threads
    # so repeated timeouts cannot accumulate unbounded live threads.
    if not _CONNECT_SLOTS.acquire(blocking=False):
        raise OverflowDenied("SubQ connection slots exhausted")
    connected: Future[None] = Future()

    def connect() -> None:
        try:
            connection.connect()
        except Exception as exc:
            connected.set_exception(exc)
        else:
            if time.monotonic() >= deadline:
                with contextlib.suppress(OSError):
                    connection.close()
            connected.set_result(None)
        finally:
            _CONNECT_SLOTS.release()

    try:
        Thread(target=connect, daemon=True).start()
    except Exception:
        _CONNECT_SLOTS.release()
        raise
    connected.result(timeout=_remaining(deadline))
    _remaining(deadline)


class _RequestRejected(OverflowDenied):
    """A complete HTTP response confirmed rejection before execution."""


def _send(cfg: SubQConfig, payload: bytes, key: str) -> _Reply:
    deadline = time.monotonic() + _TIMEOUT_SECONDS
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    url = urlsplit(cfg.base_url)
    # Direct HTTPS only. HTTPConnection never follows redirects or reads proxy settings.
    connection = http.client.HTTPSConnection(url.netloc, context=context, timeout=_remaining(deadline))
    with contextlib.closing(connection):
        _connect(connection, deadline)
        sock = connection.sock
        if sock is None:
            raise OverflowDenied("SubQ connection unavailable")

        def interrupt() -> None:
            # Header and chunk framing reads can loop internally on trickled bytes.
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)

        timer = Timer(_remaining(deadline), interrupt)
        confirmed_rejection = False
        timer.start()
        try:
            sock.settimeout(_remaining(deadline))
            connection.request(
                "POST",
                url.path + "/chat/completions",
                payload,
                {"Authorization": "Bearer " + key, "Content-Type": "application/json"},
            )
            sock.settimeout(_remaining(deadline))
            with connection.getresponse() as response:
                rejected = response.status in (400, 401, 403, 404, 422)
                if response.status != 200 and not rejected:
                    raise OverflowDenied("Unexpected SubQ status")
                buffer = bytearray()
                while response.length != 0 and len(buffer) <= cfg.max_response_bytes:
                    sock.settimeout(_remaining(deadline))
                    chunk = response.read1(min(65536, cfg.max_response_bytes + 1 - len(buffer)))
                    if not chunk:
                        if response.length:
                            raise OverflowDenied("Incomplete SubQ reply")
                        break
                    buffer.extend(chunk)
                if rejected:
                    if len(buffer) > cfg.max_response_bytes:
                        raise OverflowDenied("Oversized SubQ rejection")
                    confirmed_rejection = True
                    raise _RequestRejected("SubQ request rejected")
        finally:
            timer.cancel()
            if not confirmed_rejection:
                _remaining(deadline)
    data = bounded.loads(bytes(buffer), cfg.max_response_bytes)
    content = data["choices"][0]["message"]["content"]
    if type(content) is not str or not content.strip():
        raise OverflowDenied("Invalid SubQ reply")
    usage = data.get("usage")
    if usage is None:
        return _Reply(content)
    if not isinstance(usage, dict):
        raise OverflowDenied("Invalid SubQ usage")
    prompt, completion = usage.get("prompt_tokens"), usage.get("completion_tokens")
    if (
        type(prompt) is not int
        or not 1 <= prompt <= _MAX_COUNT
        or type(completion) is not int
        or not 1 <= completion <= _MAX_COUNT
    ):
        raise OverflowDenied("Invalid SubQ usage")
    return _Reply(content, (prompt, completion))


def complete(
    cfg: SubQConfig,
    req: SubQRequest,
    *,
    allow_subq: bool = False,
    decision: BalanceDecision,
    verify_sources: Callable[[SubQRequest], Mapping[str, str]],
    approve: Callable[[Approval], bool],
) -> str:
    """Trusted host callbacks verify every source and authorize this exact one-shot ceiling."""
    if type(cfg) is not SubQConfig or cfg.enabled is not True:
        raise OverflowDenied("SubQ disabled")
    if allow_subq is not True:
        raise OverflowDenied("SubQ requires explicit opt-in")
    if (
        type(req) is not SubQRequest
        or type(req.task_class) is not str
        or req.task_class != "mechanical"
        or type(decision) is not BalanceDecision
        or not verify_subq_decision(decision)
        or decision.task_class != req.task_class
        or type(req.model) is not str
        or req.model not in cfg.allowed_models
        or type(req.prompt) is not str
        or not req.prompt.strip()
        or len(req.prompt) > gemini.MAX_PROMPT_BYTES
        or type(req.max_tokens) is not int
        or not 1 <= req.max_tokens <= 4096
        or type(req.max_microdollars) is not int
        or not 1 <= req.max_microdollars <= cfg.prepaid_cap_microdollars
        or type(req.sensitivity) is not str
        or req.sensitivity != "public"
        or type(req.sources) is not tuple
        or not req.sources
        or any(type(source) is not str or not source.strip() for source in req.sources)
        or len(set(req.sources)) != len(req.sources)
    ):
        raise OverflowDenied("Ineligible SubQ request")
    try:
        sources = verify_sources(req)
        if (
            not isinstance(sources, Mapping)
            or set(sources) != set(req.sources)
            or any(type(label) is not str or label != "public" for label in sources.values())
        ):
            raise OverflowDenied("Unverified provenance")
        locations = gemini.fixed_locations()
        payload = _screen(req, locations.terms)
        # One token per UTF-8 byte of the entire envelope allows for chat framing.
        if req.max_microdollars < _cost(req.model, len(payload), req.max_tokens):
            raise OverflowDenied("Insufficient SubQ reservation")
        approval = Approval("subq", req.model, hashlib.sha256(payload).hexdigest(), req.max_microdollars)
        if approve(approval) is not True:
            raise OverflowDenied("Missing approval")
    except Exception:
        raise OverflowDenied("SubQ provenance, screening or approval failed") from None

    ledger = BudgetLedger(locations.home / ".local/state/safo/subq/budget.json", cfg.prepaid_cap_microdollars)
    reservation = ledger.reserve(
        req.max_microdollars,
        model=req.model,
        request_sha256=approval.request_sha256,
    )
    try:
        key = _doppler(cfg)
    except Exception:
        ledger.settle(reservation, 0)
        raise OverflowDenied("SubQ credential unavailable") from None
    try:
        reply = _send(cfg, payload, key)
    except _RequestRejected:
        ledger.settle(reservation, 0)
        raise OverflowDenied("SubQ request rejected, reservation released") from None
    except Exception:
        raise OverflowDenied("SubQ outcome unknown, reservation retained") from None
    actual = req.max_microdollars if reply.usage is None else _cost(req.model, *reply.usage)
    ledger.settle(reservation, actual, usage=reply.usage)
    return reply.content
