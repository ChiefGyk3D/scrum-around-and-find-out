# SPDX-License-Identifier: Apache-2.0
"""The guard-fix gate (#1019): CI checks that a guard change brings its proof, and that a corpus cannot shrink.

A guard is a rule that blocks or warns (rmguard, the dispatch guard, a text guard). Its fixes were checked on neutral
context and went back for more rounds. This gate holds three things in code, from a JSON config of contracts:

* floor: each contract with a corpus counts its entries and fails below the pinned floor;
* no silent shrink: against a base ref, the corpus may not have fewer entries, a floor may not be lowered, and a
  contract or corpus may not be removed;
* companion: a change to a guard file must come with a change to a companion test, and to the corpus when the contract
  has one.

    python tools/guard_fix_gate.py --config tools/guard_fix_gate.json \
        [--base origin/main | --base-from-env] [--repo DIR]

Without `--base` (or with `--base-from-env` on a non-PR event) only the floors are checked. Exit 0 pass, 1 a finding,
2 the gate could not run (a bad config, an unreadable base ref, a missing or invalid CI event or base ref): an
unreadable input never passes.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

KINDS = ("json-cases", "jsonl", "files")
EVENT_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
BASE_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,255}$")
PR_EVENTS = frozenset({"pull_request", "pull_request_target"})


class GateError(Exception):
    """The gate could not run; reported as exit 2."""


def _valid_base_ref(ref: str) -> bool:
    if not BASE_REF_RE.fullmatch(ref):
        return False
    if ".." in ref or "//" in ref or ref.endswith(("/", ".")):
        return False
    parts = ref.split("/")
    return all(part and not part.startswith(".") and not part.endswith(".lock") for part in parts)


def resolve_base_from_env(env: Mapping[str, str] | None = None) -> str | None:
    """Resolve the git base ref from CI environment variables, failing closed on missing or invalid values."""
    source = os.environ if env is None else env
    event = source["EVENT_NAME"] if "EVENT_NAME" in source else source.get("GITHUB_EVENT_NAME", "")
    if not EVENT_NAME_RE.fullmatch(event):
        raise GateError(f"--base-from-env requires a valid EVENT_NAME (got {event[:80]!r})")
    if event not in PR_EVENTS:
        return None
    base_ref = source["BASE_REF"] if "BASE_REF" in source else source.get("GITHUB_BASE_REF", "")
    if not _valid_base_ref(base_ref):
        raise GateError(f"--base-from-env on {event} requires a valid BASE_REF (got {base_ref[:80]!r})")
    return f"origin/{base_ref}"


def load_config(path: Path) -> dict[str, Any]:
    try:
        return validate(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError) as exc:
        raise GateError(f"config {path}: {exc}") from exc


def validate(config: Any) -> dict[str, Any]:
    if not isinstance(config, dict) or not isinstance(config.get("contracts"), list) or not config["contracts"]:
        raise ValueError("needs a non-empty `contracts` list")
    names: set[str] = set()
    for contract in config["contracts"]:
        if not isinstance(contract, dict) or not isinstance(contract.get("name"), str):
            raise ValueError("a contract needs a string `name`")
        if contract["name"] in names:
            raise ValueError(f"duplicate contract {contract['name']}")
        names.add(contract["name"])
        for key in ("guards", "companions"):
            value = contract.get(key)
            if not isinstance(value, list) or not value or not all(isinstance(v, str) for v in value):
                raise ValueError(f"contract {contract['name']}: `{key}` must be a non-empty list of strings")
        corpus = contract.get("corpus")
        if corpus is not None:
            valid = isinstance(corpus, dict) and corpus.get("kind") in KINDS and isinstance(corpus.get("path"), str)
            if not valid:
                raise ValueError(f"contract {contract['name']}: corpus needs a path and a kind in {KINDS}")
            if "key" in corpus and not isinstance(corpus["key"], str):
                raise ValueError(f"contract {contract['name']}: corpus `key` must be a string")
            floor = corpus.get("floor")
            if not isinstance(floor, int) or isinstance(floor, bool) or floor < 1:
                raise ValueError(f"contract {contract['name']}: corpus floor must be an integer of 1 or more")
    return config


def run_git(repo: Path, *args: str) -> str:
    try:
        done = subprocess.run(  # noqa: S603 - fixed argv of git plus this tool's own arguments, no shell, bounded time
            ["git", "-C", str(repo), *args],  # noqa: S607 - git from the PATH of the CI runner or the developer
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GateError(f"git {args[0]}: {exc}") from exc
    if done.returncode != 0:
        raise GateError(f"git {' '.join(args)}: {done.stderr.strip()[:200]}")
    return done.stdout


def count_text(text: str, corpus: dict[str, Any]) -> int:
    kind = corpus["kind"]
    if kind == "json-cases":
        data = json.loads(text)
        items = data.get(corpus.get("key", "cases")) if isinstance(data, dict) else data
        if not isinstance(items, list):
            raise GateError(f"{corpus['path']}: no list under `{corpus.get('key', 'cases')}`")
        return len(items)
    if kind == "jsonl":
        return sum(1 for line in text.splitlines() if line.strip())
    raise GateError(f"{corpus['path']}: kind {kind!r} cannot be read from one file")


def count_entries(root: Path, corpus: dict[str, Any]) -> int:
    kind = corpus.get("kind")
    if kind not in KINDS:
        raise GateError(f"unknown corpus kind {kind!r}")
    pattern = corpus["path"]
    paths = sorted(
        p for p in (root / n for n in _tree_files(root)) if glob_match(p.relative_to(root).as_posix(), pattern)
    )
    if not paths:
        raise GateError(f"corpus {pattern}: no file found")
    if kind == "files":
        return len(paths)
    try:
        return sum(count_text(p.read_text(encoding="utf-8"), {**corpus, "path": str(p)}) for p in paths)
    except (OSError, ValueError) as exc:
        raise GateError(f"corpus {pattern}: {exc}") from exc


def _tree_files(root: Path) -> list[str]:
    """Every regular file under `root` as a posix path, without descending into .git or following links."""
    names: list[str] = []
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d != ".git" and not (Path(base) / d).is_symlink()]
        for name in files:
            full = Path(base) / name
            if not full.is_symlink():
                names.append(full.relative_to(root).as_posix())
    return names


def count_at(repo: Path, ref: str, corpus: dict[str, Any]) -> int | None:
    """Entries of the corpus at `ref`; None when it did not exist there (a new corpus cannot have shrunk)."""
    names = [
        n for n in run_git(repo, "ls-tree", "-r", "--name-only", ref).splitlines() if glob_match(n, corpus["path"])
    ]
    if not names:
        return None
    if corpus["kind"] == "files":
        return len(names)
    total = 0
    for name in names:
        try:
            total += count_text(run_git(repo, "show", f"{ref}:{name}"), {**corpus, "path": name})
        except ValueError as exc:
            raise GateError(f"corpus {name} at {ref}: {exc}") from exc
    return total


def _segments(parts: list[str], pats: list[str]) -> bool:
    if not pats:
        return not parts
    head, rest = pats[0], pats[1:]
    if head == "**":
        # zero or more whole directories; a trailing `**` matches every file below
        if not rest:
            return bool(parts)
        return any(_segments(parts[i:], rest) for i in range(len(parts) + 1))
    return bool(parts) and fnmatch.fnmatchcase(parts[0], head) and _segments(parts[1:], rest)


def glob_match(name: str, pattern: str) -> bool:
    """Segment-aware glob: `*` and `?` stay inside one path segment, `**` stands for whole directories."""
    return _segments(name.split("/"), pattern.split("/"))


def matches(name: str, patterns: list[str]) -> bool:
    return any(glob_match(name, p) for p in patterns)


def check(repo: Path, config: dict[str, Any], base: str | None) -> list[str]:
    findings: list[str] = []
    contracts = config["contracts"]
    counts: dict[str, int] = {}
    for contract in contracts:
        corpus = contract.get("corpus")
        if corpus:
            try:
                have = counts[contract["name"]] = count_entries(repo, corpus)
            except GateError as exc:
                findings.append(f"{contract['name']}: {exc}")
                continue
            if have < corpus["floor"]:
                findings.append(
                    f"{contract['name']}: corpus {corpus['path']} has {have} entries, below the floor {corpus['floor']}"
                )
    if base is None:
        return findings
    try:
        run_git(repo, "rev-parse", "--verify", "--quiet", f"{base}^{{commit}}")
    except GateError as exc:
        raise GateError(f"base ref {base!r} is not readable (a shallow clone needs fetch-depth 0): {exc}") from exc
    changed = set(run_git(repo, "diff", "--name-only", f"{base}...HEAD").splitlines())
    rel = str(config["_rel"])
    old = None  # stays None when the config is new in this change: nothing to lower or remove
    if run_git(repo, "ls-tree", "--name-only", base, "--", rel).strip():
        try:
            old = validate(json.loads(run_git(repo, "show", f"{base}:{rel}")))
        except ValueError as exc:
            raise GateError(f"config at {base} is unreadable: {exc}") from exc
    old_by_name = {c["name"]: c for c in old["contracts"]} if old else {}
    new_by_name = {c["name"]: c for c in contracts}
    for name, was in old_by_name.items():
        now = new_by_name.get(name)
        if now is None:
            findings.append(f"{name}: contract removed; a guard keeps its gate")
            continue
        for key in ("guards", "companions"):
            gone = [x for x in was[key] if x not in now[key]]
            if gone:
                findings.append(f"{name}: {key} pattern removed ({', '.join(gone)}); a guard keeps its gate")
        if was.get("corpus") and not now.get("corpus"):
            findings.append(f"{name}: corpus removed from the contract")
        elif was.get("corpus"):
            old_c, new_c = was["corpus"], now["corpus"]
            if (old_c["path"], old_c["kind"], old_c.get("key")) != (new_c["path"], new_c["kind"], new_c.get("key")):
                findings.append(f"{name}: corpus definition (path, kind or key) changed; keep it, add a new contract")
            if new_c["floor"] < old_c["floor"]:
                findings.append(f"{name}: floor was lowered from {old_c['floor']} to {new_c['floor']}")
    for contract in contracts:
        touched = sorted(n for n in changed if matches(n, contract["guards"]))
        corpus = contract.get("corpus")
        grown = False
        if corpus and contract["name"] in counts:  # a corpus that could not be read was reported above
            after = counts[contract["name"]]
            before = count_at(repo, base, corpus)  # GateError here is exit 2: an unreadable base never passes
            if before is not None and after < before:
                findings.append(f"{contract['name']}: corpus has fewer entries than the base ({after} < {before})")
            grown = after > (before or 0)
            if grown and corpus["floor"] < after:
                findings.append(
                    f"{contract['name']}: corpus grew to {after} entries; raise the floor to {after} "
                    f"(it is {corpus['floor']})"
                )
        if not touched:
            continue
        if not any(matches(n, contract["companions"]) for n in changed):
            findings.append(
                f"{contract['name']}: {', '.join(touched)} changed without a change to a companion test "
                f"({', '.join(contract['companions'])})"
            )
        if corpus and contract["name"] in counts and not grown:
            findings.append(
                f"{contract['name']}: {', '.join(touched)} changed without an added case: the corpus "
                f"({corpus['path']}) must hold more entries than the base"
            )
    return findings


def main(
    argv: list[str] | None = None,
    out: Callable[[str], object] | None = None,
    env: Mapping[str, str] | None = None,
) -> int:
    emit = out or (lambda line: sys.stdout.write(line + "\n"))
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo", default=".", help="repository root (default: the current directory)")
    parser.add_argument("--config", required=True, help="contracts file, relative to --repo")
    parser.add_argument("--base", help="base ref to compare against (CI: origin/main); omit to check floors only")
    parser.add_argument(
        "--base-from-env",
        action="store_true",
        help=(
            "derive --base from EVENT_NAME/BASE_REF (or GITHUB_EVENT_NAME/GITHUB_BASE_REF); "
            "mutually exclusive with --base"
        ),
    )
    args = parser.parse_args(argv)
    repo = Path(args.repo).resolve()
    try:
        if args.base is not None and args.base_from_env:
            raise GateError("--base and --base-from-env are mutually exclusive")
        base = resolve_base_from_env(env) if args.base_from_env else args.base
        config = load_config(repo / args.config)
        config["_rel"] = args.config
        findings = check(repo, config, base)
    except GateError as exc:
        emit(f"guard-fix-gate: could not run: {exc}")
        return 2
    except Exception as exc:  # any other failure is the gate not running, never a pass or a traceback
        emit(f"guard-fix-gate: could not run: {type(exc).__name__}: {exc}")
        return 2
    for finding in findings:
        emit(f"guard-fix-gate: {finding}")
    if findings:
        return 1
    emit(f"guard-fix-gate: ok ({len(config['contracts'])} contracts{', base ' + base if base else ''})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
