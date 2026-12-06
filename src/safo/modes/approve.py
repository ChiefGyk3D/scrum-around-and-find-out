# SPDX-License-Identifier: Apache-2.0
"""Create a short-lived signed model approval at a terminal."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import secrets
import sys
from pathlib import Path

from safo import gemini, geminisign, keyapproval
from safo.context import LocalContext
from safo.errors import ConfigError
from safo.modes import LocalMode, register_local


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("model")
    parser.add_argument("--reason", required=True)


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    try:
        terminal = (ctx.stdin if ctx.stdin is not None else sys.stdin).isatty()
    except (AttributeError, OSError, ValueError):
        terminal = False
    if not terminal:
        raise ConfigError("model approval requires a terminal")
    if ctx.dry_run:
        raise ConfigError("model approval cannot run in dry-run mode")
    if gemini.MODEL_NAME.fullmatch(args.model) is None or not args.reason.strip():
        raise ConfigError("a valid model and nonempty reason are required")
    key = ctx.env.get("SAFO_APPROVAL_KEY", "")
    if not key.startswith("/") or "\x00" in key:
        raise ConfigError("SAFO_APPROVAL_KEY must name an absolute signing key path")
    base = ctx.env.get("XDG_STATE_HOME", "")
    if not base or not Path(base).is_absolute():
        base = str(ctx.home / ".local" / "state")
    now = ctx.now.astimezone(dt.UTC).replace(microsecond=0)
    expiry = now + dt.timedelta(minutes=15)

    def stamp(value: dt.datetime) -> str:
        return value.isoformat(timespec="seconds").replace("+00:00", "Z")

    payload = geminisign.canonical(
        {
            "version": 1,
            "purpose": geminisign.MODEL_APPROVAL_NAMESPACE,
            "model": args.model,
            "reason_sha256": hashlib.sha256(args.reason.encode("utf-8")).hexdigest(),
            "created": stamp(now),
            "expires_at": stamp(expiry),
            "nonce": secrets.token_hex(16),
        }
    )
    try:
        signature = geminisign.sign(key, payload.encode("ascii"), geminisign.MODEL_APPROVAL_NAMESPACE, ctx.env)
        store = keyapproval.Store(
            Path(base) / "safo" / "model-approvals",
            Path("/etc/safo/model-allowed-signers"),
            Path("/etc/safo/model-revoked-signers"),
        )
        ident = store.put(payload, signature)
    except (OSError, ValueError, UnicodeError):
        raise ConfigError("model approval could not be written") from None
    ctx.say(f"{ident} {args.model} {stamp(expiry)}")
    return 0


register_local(LocalMode("approve", "sign a model approval at a terminal", add_arguments, run))
