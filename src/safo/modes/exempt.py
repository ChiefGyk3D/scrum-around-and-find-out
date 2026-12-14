# SPDX-License-Identifier: Apache-2.0
"""safo exempt add|list|remove: the owner's way to exempt one guard false positive (#1084), see docs/exemptions.md.

`add` and `remove` need a real terminal and a touch of an enrolled approval key; an entry is stored with the key's
signature over every field of it, and the guard checks that signature each time it honors the entry. `list` reads only.
Nothing here is reachable by an agent: with no terminal there is no way to sign.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import difflib
import hashlib
import os
import re
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

from safo import exemptions, gemini, geminisign, hooks
from safo.bounded import read_bounded
from safo.context import LocalContext
from safo.errors import ConfigError
from safo.exemptions import Entry, Loaded
from safo.guardlog import file_lock, write_text
from safo.localfiles import add_agents_arguments
from safo.modes import LocalMode, approve, register_local

DEFAULT_DAYS = 7
MAX_BRIEF_BYTES = 1_048_576
HEADER = (
    "# Owner-signed exemptions for the dispatch guard. Change only with `safo exempt`; a hand edit is ignored by the\n"
    "# guard (each entry carries a key signature over its fields). See docs/exemptions.md.\n"
)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("action", choices=("add", "list", "remove"))
    parser.add_argument("ident", nargs="?", help="remove: the entry id shown by list (at least 6 characters)")
    parser.add_argument("--rule", default="", help="add: the guard rule id to exempt")
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--issue", default="", help="add: scope to briefs whose issue line is OWNER/REPO#N")
    scope.add_argument("--digest", default="", help="add: scope to one brief by its SHA-256 (64 lowercase hex)")
    scope.add_argument("--brief-file", default="", help="add: scope to the exact brief text in this file")
    scope.add_argument(
        "--contains",
        default="",
        help=f"add: scope to briefs containing this text (at most {exemptions.MAX_SUBSTRING} characters, literal)",
    )
    parser.add_argument("--reason", default="", help="add: why the exemption is right")
    parser.add_argument(
        "--days", type=int, default=DEFAULT_DAYS, help=f"add: days until it expires (1 to {exemptions.MAX_DAYS})"
    )
    parser.add_argument(
        "--file",
        default="",
        help="the exemptions file (default: $SAFO_EXEMPTIONS, else ~/.config/safo/exemptions.yaml)",
    )
    parser.add_argument(
        "--key", default=None, help="add and remove: the signing key file (default: scan enrolled keys)"
    )
    gui = parser.add_mutually_exclusive_group()
    gui.add_argument("--gui", action="store_true", help="force the dialog")
    gui.add_argument("--no-gui", action="store_true", help="require terminal prompts")
    add_agents_arguments(parser)


def _path(ctx: LocalContext, args: argparse.Namespace) -> Path:
    if args.file:
        path = Path(args.file)
        if not path.is_absolute() or "\x00" in args.file:
            raise ConfigError("--file must be an absolute path")
        return path
    path = exemptions.default_path(ctx.env)
    if path is None:
        raise ConfigError("no exemptions path: set HOME or SAFO_EXEMPTIONS")
    return path


def _today(ctx: LocalContext) -> dt.date:
    return ctx.now.astimezone(dt.UTC).date()


def _terminal(ctx: LocalContext) -> Any:
    stream = ctx.stdin if ctx.stdin is not None else sys.stdin
    try:
        ok = stream.isatty() and ctx.out.isatty() and approve._terminal_available()
    except (AttributeError, OSError, ValueError):
        ok = False
    if not ok or ctx.dry_run:
        raise ConfigError("safo exempt add and remove need a real terminal for input and output (and no --dry-run)")
    return stream


def _entry_dict(entry: Entry) -> dict[str, str]:
    return {
        "rule": entry.rule,
        "match": entry.match,
        "value": entry.value,
        "reason": entry.reason,
        "expires": entry.expires.isoformat(),
        "created": entry.created.isoformat(),
        "created_by": entry.created_by,
        "signature": entry.signature,
    }


def _dump(entries: list[Entry]) -> str:
    body = yaml.safe_dump(
        {"version": 1, "exemptions": [_entry_dict(e) for e in entries]},
        sort_keys=False,
        default_flow_style=False,
        allow_unicode=False,
        width=10_000,
    )
    return HEADER + body


def _creator(env: Mapping[str, str]) -> str:
    name = re.sub(r"[^a-z0-9._-]", "", env.get("USER", "").lower())[:64]
    return name if re.fullmatch(r"[a-z0-9][a-z0-9._-]*", name) else "owner"


def _scope(args: argparse.Namespace) -> tuple[str, str]:
    if args.issue:
        return "issue", args.issue
    if args.digest:
        return "digest", args.digest
    if args.brief_file:
        try:
            raw = read_bounded(Path(args.brief_file), MAX_BRIEF_BYTES + 1)
        except OSError:
            raise ConfigError("the brief file cannot be read") from None
        if len(raw) > MAX_BRIEF_BYTES:
            raise ConfigError("the brief file is too large")
        try:
            return "digest", exemptions.brief_digest(raw.decode("utf-8"))
        except UnicodeError:
            raise ConfigError("the brief file is not UTF-8 text") from None
    if args.contains:
        return "substring", args.contains
    raise ConfigError("add needs one scope: --issue, --digest, --brief-file or --contains")


def _load_for_change(path: Path, today: dt.date) -> Loaded:
    loaded = exemptions.load(path, today)
    if loaded.file_problem:
        raise ConfigError(f"the exemptions file is not usable ({loaded.file_problem}); fix or remove it first")
    return loaded


def _sign(ctx: LocalContext, args: argparse.Namespace, payload: str, label: str) -> str:
    """The signature of an enrolled key over `payload`, by the same signing path as a model approval."""
    expiry = approve._clock() + dt.timedelta(minutes=10)
    env = approve._signing_environment(
        ctx.env,
        f"exemption {label}"[:60],
        hashlib.sha256(payload.encode("ascii")).hexdigest(),
        expiry.isoformat(timespec="seconds"),
        gui=args.gui,
        no_gui=args.no_gui,
        tty=approve._terminal_available(),
    )
    data = payload.encode("ascii")
    try:
        if approve._explicit_key(ctx, args):
            key = approve._signing_key(ctx, args)
            signature = geminisign.sign(key, data, geminisign.MODEL_APPROVAL_NAMESPACE, env)
            geminisign.verify(
                geminisign.Trust(hooks.MODEL_SIGNERS, hooks.MODEL_REVOKED),
                data,
                signature,
                namespace=geminisign.MODEL_APPROVAL_NAMESPACE,
            )
            return signature
        candidates, skipped = approve._scan_candidates(ctx, args)
        return approve._sign_first(ctx, candidates, skipped, data, env, expiry)
    except gemini.RefusedError as failure:
        raise ConfigError(f"not signed; nothing was written: {str(failure).split(';')[0]}") from None


def _write(path: Path, entries: list[Entry], ctx: LocalContext) -> None:
    """Replace the file atomically, after a private dated backup of the old one and a shown diff."""
    text = _dump(entries)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = path.with_name(path.name + ".lock")
    with file_lock(lock, check_dir=False):
        old = ""
        if os.path.lexists(path):
            raw = read_bounded(path, exemptions.MAX_FILE_BYTES + 1)
            old = raw.decode("utf-8", "replace")
            stamp = ctx.now.astimezone(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
            backup = path.with_name(f"{path.name}.bak-{stamp}")
            fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(raw)
            ctx.say(f"backup: {backup}")
        diff = [
            line
            for line in difflib.unified_diff(old.splitlines(), text.splitlines(), "before", "after", lineterm="", n=0)
            if not line.startswith("+    ") or "signature" not in line
        ]
        for line in diff[:40]:
            ctx.say(line[:160])
        write_text(path, text, 0o600, check_dir=False)


def _summary(entry: Entry) -> str:
    value = entry.value if len(entry.value) <= 60 else entry.value[:57] + "..."
    return f"{entry.ident} rule={entry.rule} {entry.match}={value!r} expires={entry.expires} by={entry.created_by}"


def _add(ctx: LocalContext, args: argparse.Namespace) -> int:
    stream = _terminal(ctx)
    path = _path(ctx, args)
    today = _today(ctx)
    if args.rule not in exemptions.EXEMPTABLE:
        never = ", ".join(exemptions.NEVER_EXEMPT)
        raise ConfigError(f"--rule must be one of: {', '.join(exemptions.EXEMPTABLE)} (never exemptable: {never})")
    if not 1 <= args.days <= exemptions.MAX_DAYS:
        raise ConfigError(f"--days must be 1 to {exemptions.MAX_DAYS}")
    reason = args.reason.strip()
    if not reason:
        raise ConfigError("--reason is required")
    match, value = _scope(args)
    loaded = _load_for_change(path, today)
    if len(loaded.everything) >= exemptions.MAX_ENTRIES:
        raise ConfigError(f"the file already holds {exemptions.MAX_ENTRIES} entries; remove some first")
    unsigned = Entry(
        args.rule,
        match,
        value,
        reason,
        today + dt.timedelta(days=args.days),
        today,
        _creator(ctx.env),
        "",
        len(loaded.everything) + 1,
    )
    try:
        exemptions._parse_entry(_entry_dict(unsigned), unsigned.position)  # the same checks the guard's reader makes
    except exemptions.ExemptionFileError as err:
        raise ConfigError(str(err)) from None
    if any((e.rule, e.match, e.value) == (unsigned.rule, match, value) for e in loaded.everything):
        raise ConfigError("an entry for that rule and scope exists; remove it first")
    ctx.say("Exempt this guard rule for this scope?")
    ctx.say(f"  rule:    {unsigned.rule}")
    ctx.say(f"  scope:   {match}: {value}")
    ctx.say(f"  reason:  {reason}")
    ctx.say(f"  expires: {unsigned.expires} ({args.days} days)")
    ctx.say(f"  never exemptable: {', '.join(exemptions.NEVER_EXEMPT)}")
    ctx.say("Type y to sign with your approval key:")
    if stream.readline().strip().lower() != "y":
        raise ConfigError("exemption declined")
    signature = _sign(ctx, args, unsigned.payload(), unsigned.rule)
    entry = dataclasses.replace(unsigned, signature=signature)
    _write(path, [*loaded.everything, entry], ctx)
    check = exemptions.load(path, today)
    if entry.ident not in {e.ident for e in check.entries} or not exemptions.signature_ok(entry):
        raise ConfigError("read-back failed: the entry was written but does not verify; run safo exempt list")
    ctx.say(f"added {_summary(entry)}; read back and verified")
    return 0


def _state(entry: Entry, loaded: Loaded) -> str:
    ignored = dict(loaded.ignored)
    if entry.position in ignored:
        return "ignored: " + ignored[entry.position]
    return "valid" if exemptions.signature_ok(entry) else "ignored: signature does not verify"


def _list(ctx: LocalContext, args: argparse.Namespace) -> int:
    path = _path(ctx, args)
    loaded = exemptions.load(path, _today(ctx))
    if not loaded.present:
        ctx.say("no exemptions file; nothing is exempted")
        return 0
    if loaded.file_problem:
        ctx.say(f"the exemptions file is unusable, so NO exemption applies: {loaded.file_problem}")
        return 1
    if not loaded.everything:
        ctx.say("the exemptions file has no entries")
    for entry in loaded.everything:
        ctx.say(f"{_summary(entry)} [{_state(entry, loaded)}]")
        ctx.say(f"    reason: {entry.reason}")
    return 0


def _remove(ctx: LocalContext, args: argparse.Namespace) -> int:
    stream = _terminal(ctx)
    path = _path(ctx, args)
    ident = (args.ident or "").lower()
    if not re.fullmatch(r"[0-9a-f]{6,12}", ident):
        raise ConfigError("remove needs the entry id from safo exempt list (6 to 12 hex characters)")
    loaded = _load_for_change(path, _today(ctx))
    found = [e for e in loaded.everything if e.ident.startswith(ident)]
    if len(found) != 1:
        raise ConfigError("no entry, or more than one entry, matches that id")
    ctx.say(f"Remove {_summary(found[0])}?")
    ctx.say("Type y to confirm with your approval key:")
    if stream.readline().strip().lower() != "y":
        raise ConfigError("removal declined")
    removal = geminisign.canonical({"version": 1, "purpose": exemptions.PURPOSE + "-remove", "id": found[0].ident})
    _sign(ctx, args, removal, "remove")
    _write(path, [e for e in loaded.everything if e is not found[0]], ctx)
    ctx.say(f"removed {found[0].ident}")
    return 0


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    if args.action != "add" and (
        args.rule or args.issue or args.digest or args.brief_file or args.contains or args.reason
    ):
        raise ConfigError("scope, rule and reason options are for add only")
    if args.action != "remove" and args.ident:
        raise ConfigError("an id is for remove only")
    if args.action == "add":
        return _add(ctx, args)
    if args.action == "remove":
        return _remove(ctx, args)
    return _list(ctx, args)


register_local(LocalMode("exempt", "owner-signed exemptions for the dispatch guard", add_arguments, run))
