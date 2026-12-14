# SPDX-License-Identifier: Apache-2.0
"""safo exempt add|list|remove: the owner's way to exempt one guard false positive (#1084), see docs/exemptions.md.

`add` and `remove` need a real terminal and a touch of an enrolled approval key. Each one writes a new signed manifest
(a generation number and the identifiers of every live entry) and the key signs that; the guard honors only entries the
current manifest lists, and pins the highest generation it has seen. `list` reads only. Nothing here is reachable by an
agent: with no terminal there is no way to sign.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import datetime as dt
import difflib
import hashlib
import os
import re
import secrets
import stat
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

from safo import exemptions, gemini, geminisign, hooks
from safo.bounded import read_bounded
from safo.context import LocalContext
from safo.errors import ConfigError
from safo.exemptions import Entry, Loaded, Manifest
from safo.guardlog import file_lock, write_text
from safo.localfiles import add_agents_arguments
from safo.modes import LocalMode, approve, register_local

DEFAULT_DAYS = 7
MAX_BRIEF_BYTES = 1_048_576
HEADER = (
    "# Owner-signed exemptions for the dispatch guard. Change only with `safo exempt`; a hand edit is ignored by the\n"
    "# guard (the manifest carries a key signature over the live entries). See docs/exemptions.md.\n"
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
        "nonce": entry.nonce,
    }


def _dump(entries: list[Entry], manifest: Manifest | None) -> str:
    data: dict[str, Any] = {"version": 1, "exemptions": [_entry_dict(e) for e in entries]}
    if manifest is not None:
        data["manifest"] = {
            "generation": manifest.generation,
            "idents": sorted(manifest.idents),
            "signature": manifest.signature,
        }
    return HEADER + yaml.safe_dump(data, sort_keys=False, default_flow_style=False, allow_unicode=False, width=10_000)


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
    """The file as it stands, which must be usable and (when it has entries) carry a manifest that verifies."""
    loaded = exemptions.load(path, today)
    if loaded.file_problem:
        raise ConfigError(f"the exemptions file is not usable ({loaded.file_problem}); fix or remove it first")
    if loaded.everything and not exemptions.manifest_ok(loaded.manifest):
        raise ConfigError("the manifest of the exemptions file does not verify; fix or remove the file first")
    return loaded


def _live(ctx: LocalContext, loaded: Loaded, state: exemptions.State) -> list[Entry]:
    """The entries the current manifest lists. Anything else in the file is not blessed again. With the state file
    missing (and the file past its first generation or holding a one-shot entry) nobody can say which one-shot entries
    were used, so those are left out of the new manifest rather than revived."""
    listed = set(loaded.manifest.idents) if loaded.manifest else set()
    live = [e for e in loaded.everything if e.ident in listed]
    if not state.present and exemptions.needs_state(loaded):
        dropped = [e for e in live if e.rule in exemptions.DIGEST_ONLY]
        if dropped:
            ctx.say(
                f"the state file is missing: {len(dropped)} one-shot entries cannot be shown unused and are dropped"
            )
        live = [e for e in live if e not in dropped]
    return live


def _state(path: Path) -> exemptions.State:
    try:
        return exemptions.load_state(exemptions.state_path(path))
    except exemptions.ExemptionFileError as err:
        raise ConfigError(f"the exemptions state file is not usable ({err}); fix or remove it first") from None


def _next_generation(loaded: Loaded, state: exemptions.State) -> int:
    return max(loaded.manifest.generation if loaded.manifest else 0, state.generation) + 1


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


def _private_dir(folder: Path) -> None:
    """The backup directory: made 0700, or checked to be ours, a real directory and closed to others."""
    with contextlib.suppress(FileExistsError):
        os.mkdir(folder, 0o700)
    info = os.lstat(folder)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ConfigError("the exemptions backup directory is not a private directory of yours")


def _write(path: Path, entries: list[Entry], manifest: Manifest, ctx: LocalContext) -> None:
    """Replace the file atomically, after a private dated backup of the old one (in the backup directory) and a shown
    diff, then pin the new generation in the state file and forget used one-shot entries that are gone."""
    text = _dump(entries, manifest)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with file_lock(path.with_name(path.name + ".lock"), check_dir=False):
        old = ""
        if os.path.lexists(path):
            raw = read_bounded(path, exemptions.MAX_FILE_BYTES + 1)
            old = raw.decode("utf-8", "replace")
            folder = exemptions.backup_dir(path)
            _private_dir(folder)
            stamp = ctx.now.astimezone(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
            backup = folder / f"{path.name}.{stamp}-{secrets.token_hex(3)}"
            fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(raw)
            ctx.say(f"backup: {backup}")
        diff = difflib.unified_diff(old.splitlines(), text.splitlines(), "before", "after", lineterm="", n=0)
        for line in [x for x in diff if "signature" not in x and "nonce" not in x][:40]:
            ctx.say(line[:160])
        write_text(path, text, 0o600, check_dir=False)
    try:
        exemptions.pin(exemptions.state_path(path), manifest.generation, (), frozenset(manifest.idents), create=True)
    except (exemptions.ExemptionFileError, OSError, TimeoutError):
        raise ConfigError("the file was written but its generation could not be pinned; run safo exempt list") from None


def _summary(entry: Entry) -> str:
    value = entry.value if len(entry.value) <= 60 else entry.value[:57] + "..."
    return f"{entry.short} rule={entry.rule} {entry.match}={value!r} expires={entry.expires} by={entry.created_by}"


def _manifest_for(
    ctx: LocalContext, args: argparse.Namespace, idents: set[str], generation: int, label: str
) -> Manifest:
    unsigned = Manifest(generation, tuple(sorted(idents)))
    return dataclasses.replace(unsigned, signature=_sign(ctx, args, unsigned.payload(), label))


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
    if args.rule in exemptions.DIGEST_ONLY and match != "digest":
        raise ConfigError(f"{args.rule} is exempted for one exact brief only: use --digest or --brief-file")
    loaded = _load_for_change(path, today)
    state = _state(path)
    live = _live(ctx, loaded, state)
    if len(live) >= exemptions.MAX_ENTRIES:
        raise ConfigError(f"the file already holds {exemptions.MAX_ENTRIES} entries; remove some first")
    entry = Entry(
        args.rule,
        match,
        value,
        reason,
        today + dt.timedelta(days=args.days),
        today,
        _creator(ctx.env),
        secrets.token_hex(16),
        len(live) + 1,
    )
    try:
        exemptions._parse_entry(_entry_dict(entry), entry.position)  # the same checks the guard's reader makes
    except exemptions.ExemptionFileError as err:
        raise ConfigError(str(err)) from None
    if any((e.rule, e.match, e.value) == (entry.rule, match, value) for e in live):
        raise ConfigError("an entry for that rule and scope exists; remove it first")
    ctx.say("Exempt this guard rule for this scope?")
    ctx.say(f"  rule:    {entry.rule}")
    ctx.say(f"  scope:   {match}: {value}")
    ctx.say(f"  reason:  {reason}")
    ctx.say(f"  expires: {entry.expires} ({args.days} days)")
    if entry.rule in exemptions.DIGEST_ONLY:
        ctx.say("  one-shot: the first exempted dispatch uses this entry up")
    ctx.say(f"  never exemptable: {', '.join(exemptions.NEVER_EXEMPT)}")
    ctx.say("Type y to sign with your approval key:")
    if stream.readline().strip().lower() != "y":
        raise ConfigError("exemption declined")
    entries = [*live, entry]
    manifest = _manifest_for(ctx, args, {e.ident for e in entries}, _next_generation(loaded, state), entry.rule)
    _write(path, entries, manifest, ctx)
    check = exemptions.load(path, today)
    if entry.ident not in {e.ident for e in check.entries} or not exemptions.manifest_ok(check.manifest):
        raise ConfigError("read-back failed: the entry was written but does not verify; run safo exempt list")
    ctx.say(f"added {_summary(entry)}; read back and verified")
    return 0


def _status(entry: Entry, loaded: Loaded, state: exemptions.State | None, verified: bool) -> str:
    ignored = dict(loaded.ignored)
    if entry.position in ignored:
        return "ignored: " + ignored[entry.position]
    if not verified:
        return "ignored: the manifest signature does not verify"
    if state is not None and loaded.manifest is not None and loaded.manifest.generation < state.generation:
        return "ignored: the file is older than a generation already seen (rolled back)"
    if state is not None and entry.ident in state.consumed:
        return "used up (one-shot)"
    return "valid"


def _list(ctx: LocalContext, args: argparse.Namespace) -> int:
    path = _path(ctx, args)
    loaded = exemptions.load(path, _today(ctx))
    if not loaded.present:
        ctx.say("no exemptions file; nothing is exempted")
        return 0
    if loaded.file_problem:
        ctx.say(f"the exemptions file is unusable, so NO exemption applies: {loaded.file_problem}")
        return 1
    state: exemptions.State | None
    try:
        state = exemptions.load_state(exemptions.state_path(path))
    except exemptions.ExemptionFileError as err:
        ctx.say(f"the exemptions state file is unusable, so NO exemption applies: {err}")
        state = None
    if state is not None and not state.present and exemptions.needs_state(loaded):
        ctx.say("the exemptions state file is missing, so NO exemption applies (add or remove an entry to recreate it)")
        state = None
    if loaded.manifest is not None:
        ctx.say(
            f"manifest generation {loaded.manifest.generation}; pinned generation {state.generation if state else '?'}"
        )
    if not loaded.everything:
        ctx.say("the exemptions file has no entries")
    verified = exemptions.manifest_ok(loaded.manifest)
    for entry in loaded.everything:
        ctx.say(f"{_summary(entry)} [{_status(entry, loaded, state, verified)}]")
        ctx.say(f"    reason: {entry.reason}")
    return 0 if state is not None else 1


def _remove(ctx: LocalContext, args: argparse.Namespace) -> int:
    stream = _terminal(ctx)
    path = _path(ctx, args)
    ident = (args.ident or "").lower()
    if not re.fullmatch(r"[0-9a-f]{6,64}", ident):
        raise ConfigError("remove needs the entry id from safo exempt list (at least 6 hex characters)")
    loaded = _load_for_change(path, _today(ctx))
    state = _state(path)
    live = _live(ctx, loaded, state)
    found = [e for e in live if e.ident.startswith(ident)]
    if len(found) != 1:
        raise ConfigError("no entry, or more than one entry, matches that id")
    ctx.say(f"Remove {_summary(found[0])}?")
    ctx.say("Type y to confirm with your approval key:")
    if stream.readline().strip().lower() != "y":
        raise ConfigError("removal declined")
    entries = [e for e in live if e is not found[0]]
    manifest = _manifest_for(ctx, args, {e.ident for e in entries}, _next_generation(loaded, state), "remove")
    _write(path, entries, manifest, ctx)
    ctx.say(f"removed {found[0].short}")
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
