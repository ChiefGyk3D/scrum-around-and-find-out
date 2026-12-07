# SPDX-License-Identifier: Apache-2.0
"""Create a short-lived signed model approval at a terminal."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import secrets
import sys
from pathlib import Path

from safo import geminisign, keyapproval
from safo.broker.records import parse_stamp
from safo.context import LocalContext
from safo.errors import ConfigError
from safo.localfiles import add_agents_arguments, agents_path, load_agents_for
from safo.modes import LocalMode, register_local


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("challenge", nargs="?")
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--key", default="")
    add_agents_arguments(parser)


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    base = ctx.env.get("XDG_STATE_HOME", "")
    if not base or not Path(base).is_absolute():
        base = str(ctx.home / ".local" / "state")
    store = keyapproval.Store(
        Path(base) / "safo" / "model-approvals",
        Path("/etc/safo/model-allowed-signers"),
        Path("/etc/safo/model-revoked-signers"),
    )
    now = ctx.now.astimezone(dt.UTC).replace(microsecond=0)
    challenges = store.challenges(now)
    if args.list:
        for item in challenges:
            created = parse_stamp(item.created)
            if created is None:
                continue
            age = int((now - created).total_seconds() // 60)
            ctx.say(f"{item.id} {item.model} {item.brief_digest[:12]} {age} minutes")
        return 0
    try:
        stream = ctx.stdin if ctx.stdin is not None else sys.stdin
        terminal = stream.isatty()
    except (AttributeError, OSError, ValueError):
        terminal = False
    if not terminal:
        raise ConfigError("model approval requires a terminal")
    if ctx.dry_run:
        raise ConfigError("model approval cannot run in dry-run mode")
    challenge = next((item for item in challenges if item.id == args.challenge), None)
    if challenge is None:
        raise ConfigError("pending challenge not found")
    ctx.say(f"{challenge.model} {challenge.brief_digest[:12]} {challenge.excerpt} {challenge.issue}")
    ctx.say("Approve this dispatch? [y/N]")
    if stream.readline().strip().lower() != "y":
        raise ConfigError("model approval declined")
    ctx.say("Reason:")
    reason = stream.readline().strip()
    if not reason:
        raise ConfigError("a nonempty reason is required")
    key = args.key or ctx.env.get("SAFO_APPROVAL_KEY", "")
    if not key and agents_path(ctx, args).is_file():
        key = load_agents_for(ctx, args).hooks.approval_key_file
    if not key.startswith("/") or "\x00" in key:
        raise ConfigError("signing key must be an absolute path")
    now = ctx.now.astimezone(dt.UTC).replace(microsecond=0)
    expiry = now + dt.timedelta(minutes=15)

    def stamp(value: dt.datetime) -> str:
        return value.isoformat(timespec="seconds").replace("+00:00", "Z")

    payload = geminisign.canonical(
        {
            "version": 1,
            "purpose": geminisign.MODEL_APPROVAL_NAMESPACE,
            "model": challenge.model,
            "brief_digest": challenge.brief_digest,
            "reason_sha256": hashlib.sha256(reason.encode("utf-8")).hexdigest(),
            "created": stamp(now),
            "expires_at": stamp(expiry),
            "nonce": secrets.token_hex(16),
        }
    )
    try:
        signature = geminisign.sign(key, payload.encode("ascii"), geminisign.MODEL_APPROVAL_NAMESPACE, ctx.env)
        ident = store.put(payload, signature)
    except (OSError, ValueError, UnicodeError):
        raise ConfigError("model approval could not be written") from None
    ctx.say(f"{ident} {challenge.model} {stamp(expiry)}")
    return 0


register_local(LocalMode("approve", "sign a model approval at a terminal", add_arguments, run))
