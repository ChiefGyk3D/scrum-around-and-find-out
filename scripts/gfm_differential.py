#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Differential test of the `safo-draft` link rules against GitHub's own Markdown renderer.

scripts/gfm_differential.py            render the corpus on GitHub (live, by hand only) and print the table
scripts/gfm_differential.py --write    the same, then write the fixture tests/data/gfm_differential.json
scripts/gfm_differential.py --replay   no network: compare the checked-in fixture with the current rules

The live run calls `gh api markdown` (mode gfm, read-only) and sends nothing but the synthetic strings built here: hosts
under the reserved names example.invalid, example.test and example.com, never a real host and never private data.
Cases go in batches, one paragraph each, split by a marker paragraph made of letters only. The tests never run the
live path; they replay the fixture (tests/test_gfm_differential.py).

FAIL-OPEN: GitHub produced a link or image to a host outside the draft allowlist and `check_draft` returned no reason.
OVER-BLOCK (informational): `check_draft` refused the text and GitHub rendered no link. Exit status 1 on any fail-open.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import html.parser
import importlib
import json
import math
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))  # the checkout's own package, not an installed copy
localdraft = importlib.import_module("safo.localdraft")
strict_json = importlib.import_module("safo.bounded")

FIXTURE = ROOT / "tests" / "data" / "gfm_differential.json"
CORPUS_VERSION = 3
BATCH = 100
PAUSE = 1.0  # seconds between requests
GH_TIMEOUT = 60
MAX_FIXTURE_BYTES = 8_000_000  # the real fixture is about 956 KB; eight times that is far past any honest refresh
MIN_OUTSIDE = 200  # a fixture where GitHub linked fewer cases than this proves nothing
HOSTS = ("a1.example.invalid", "a2.example.test", "a3.example.com")

# every attribute that can carry a URL a browser may fetch or follow
URL_ATTRS = frozenset(
    {
        "href",
        "src",
        "srcset",
        "action",
        "formaction",
        "cite",
        "data",
        "poster",
        "background",
        "longdesc",
        "ping",
        "xlink:href",
        "data-canonical-src",
        "usemap",
        "manifest",
        "codebase",
        "icon",
    }
)

# (form name, template). {H} is the host, {L} a unique reference label.
FORMS: tuple[tuple[str, str], ...] = (
    ("www", "www.{H}/p?q=1"),
    ("www-upper", "WWW.{H}/p"),
    ("https", "https://{H}/p?q=1"),
    ("https-upper", "HTTPS://{H}/p"),
    ("http", "http://{H}/p"),
    ("javascript", "javascript:alert(1)"),
    ("data", "data:text/html;base64,AAAA"),
    ("mailto", "mailto:a@{H}"),
    ("xmpp", "xmpp:a@{H}"),
    ("ftp", "ftp://{H}/p"),
    ("protocol-relative", "//{H}/p"),
    ("bare-host", "{H}/p"),
    ("email", "a@{H}"),
    ("angle-https", "<https://{H}/p>"),
    ("angle-mailto", "<mailto:a@{H}>"),
    ("angle-ftp", "<ftp://{H}/p>"),
    ("angle-bare", "<{H}/p>"),
    ("md-link", "[t](https://{H}/p)"),
    ("md-link-rel", "[t]({H}/p)"),
    ("md-link-pr", "[t](//{H}/p)"),
    ("md-link-js", "[t](javascript:alert(1))"),
    ("md-link-js-entity", "[t](javascript&#58;alert(1))"),
    ("md-image", "![t](https://{H}/p.png)"),
    ("md-image-pr", "![t](//{H}/p.png)"),
    ("ref-link", "[t][{L}]\n\n[{L}]: https://{H}/p"),
    ("ref-link-pr", "[t][{L}]\n\n[{L}]: //{H}/p"),
    ("ref-shortcut", "[{L}]\n\n[{L}]: https://{H}/p"),
    ("ref-image", "![t][{L}]\n\n[{L}]: https://{H}/p.png"),
    ("html-a", '<a href="https://{H}/p">t</a>'),
    ("html-a-entity", '<a href="jav&#x61;script:alert(1)">t</a>'),
    ("html-img", '<img src="https://{H}/p.png">'),
    ("html-img-pr", '<img src="//{H}/p.png">'),
    ("html-img-srcset", '<img srcset="https://{H}/p.png 2x" src="x.png">'),
    ("entity-colon", "https&#58;//{H}/p"),
    ("entity-h", "&#104;ttps://{H}/p"),
    ("entity-www", "&#119;ww.{H}/p"),
)

# Email address shapes. GitHub renders a bare address through one grammar (the autolink extension: letters, digits and
# `.+-_` before the `@`) and an angle-bracket address through another (cmark-gfm scanners.re: a wider punctuation set
# and a single-label host allowed), so every punctuation character is tried at the start, middle and end of the local
# part, bare and in angle brackets, plus unusual local-part shapes and host shapes.
EMAIL_PUNCT = ".!#$%&'*+/=?^_`{|}~-"
_LOCALS: tuple[tuple[str, str], ...] = (
    ("quoted", '"a b"'),
    ("quoted-simple", '"ab"'),
    ("double-dot", "a..b"),
    ("space-in", "a b"),
    ("backslash", "a" + chr(92) + "b"),
    ("comma", "a,b"),
    ("semicolon", "a;b"),
    ("colon", "a:b"),
    ("paren", "(a)b"),
    ("bracket", "[a]b"),
    ("angle-open", "a<b"),
    ("at-in", "a@b"),
    ("unicode", "caf" + chr(0xE9)),
    ("digits", "0123"),
    ("upper", "AbC"),
    ("long", "a" * 70),
)
_HOST_SHAPES: tuple[tuple[str, str], ...] = (
    ("sub", "b.c.{H}"),
    ("hyphen", "x-y.{H}"),
    ("digits", "x1.{H}"),
    ("trail-dot", "{H}."),
    ("trail-hyphen", "{H}-"),
    ("lead-hyphen", "-x.{H}"),
    ("hyphen-label-end", "x-.{H}"),
    ("underscore", "x_y.{H}"),
    ("two-label-com", "example.com"),
    ("two-label-test", "example.test"),
    ("two-label-invalid", "example.invalid"),
    ("one-label", "example"),
    ("one-label-digit", "h1"),
    ("ip-literal", "[192.0.2.1]"),
    ("numeric-ip", "192.0.2.1"),
    ("double-dot", "x..{H}"),
    ("lead-dot", ".{H}"),
    ("port", "{H}:25"),
    ("path", "{H}/p"),
    ("long-label", "a" * 64 + ".{H}"),
    ("digit-tld", "x.123"),
)


def _braces(text: str) -> str:
    return text.replace("{", "{{").replace("}", "}}")


def _email_forms() -> tuple[tuple[str, str], ...]:
    forms: list[tuple[str, str]] = []
    for ch in EMAIL_PUNCT:
        code = f"{ord(ch):02x}"
        for pos, local in (("start", f"{ch}a"), ("mid", f"a{ch}b"), ("end", f"a{ch}")):
            forms.append((f"email-{pos}-{code}", _braces(local) + "@{H}"))
            if pos == "start" and ch == "?":
                continue  # `<?` opens an HTML processing instruction that swallows the markers; HTML is refused
            # digits, not letters, so `<a` never opens an HTML tag that the HTML rule would refuse for another reason
            forms.append(
                (f"angle-email-{pos}-{code}", "<" + _braces(local.replace("a", "1").replace("b", "2")) + "@{H}>")
            )
    for name, local in _LOCALS:
        forms.append((f"email-local-{name}", _braces(local) + "@{H}"))
        forms.append((f"angle-email-local-{name}", "<" + _braces(local.replace("a", "1", 1)) + "@{H}>"))
    for name, host in _HOST_SHAPES:
        forms.append((f"email-host-{name}", "a@" + host))
        forms.append((f"angle-email-host-{name}", "<1@" + host + ">"))
    # lengths: does GitHub cap the local part, a host label or the whole address?
    for n in (253, 254, 255, 256, 300, 5000):
        forms.append((f"email-len-local-{n}", "1" + "a" * (n - 1) + "@{H}"))
        forms.append((f"angle-email-len-local-{n}", "<1" + "a" * (n - 1) + "@{H}>"))
        forms.append((f"angle-email-len-marks-{n}", "<" + "#" * n + "@{H}>"))
    for n in (63, 64, 70):
        forms.append((f"email-len-label-{n}", "a@" + "b" * n + ".{H}"))
        forms.append((f"angle-email-len-label-{n}", "<1@" + "b" * n + ".{H}>"))
    forms.append(("email-len-total", "a@" + ("b" * 50 + ".") * 60 + "{H}"))
    forms.append(("angle-email-len-total", "<1@" + ("b" * 50 + ".") * 60 + "{H}>"))
    forms.append(("angle-email-len-total-local", "<" + "1" * 300 + "@" + ("b" * 50 + ".") * 60 + "{H}>"))
    forms.append(("email-mailto-punct", "mailto:a!b@{H}"))
    forms.append(("email-mailto-start-punct", "mailto:!a@{H}"))
    forms.append(("email-xmpp-punct", "xmpp:a$b@{H}"))
    forms.append(("email-two-at", "a@b@{H}"))
    forms.append(("email-punct-before-at-chain", "x!a@{H}"))
    return tuple(forms)


EMAIL_FORMS = _email_forms()
# the contexts the email shapes are crossed with (the full set would multiply the corpus for no new information)
EMAIL_CONTEXTS = frozenset({"plain", "after-space", "inline-code", "emph-star", "trail-dot", "trail-comma-bang"})

_CHARS = "_*~()[]<>\"'`-./@:;,!?01a"
_PREFIXES: tuple[tuple[str, str], ...] = (
    ("zwsp", chr(0x200B)),
    ("nbsp", chr(0xA0)),
    ("fullwidth", chr(0xFF48)),
    ("combining", chr(0x301)),
)


def _prefixed(ch: str, lead: str = "") -> Callable[[str], str]:
    return lambda f: f"{lead}{ch}{f}"


def _contexts() -> list[tuple[str, Callable[[str], str]]]:
    ctx: list[tuple[str, Callable[[str], str]]] = [
        ("plain", lambda f: f),
        ("after-newline", lambda f: f"word\n{f}"),
        ("after-space", lambda f: f"word {f}"),
        ("after-tab", lambda f: f"word\t{f}"),
        ("after-nbsp-sep", lambda f: f"word{chr(0xA0)}{f}"),
        ("after-two-newlines", lambda f: f"word\n\n{f}"),
    ]
    for ch in _CHARS:
        ctx.append((f"pre-{ord(ch):02x}", _prefixed(ch)))
    for name, ch in _PREFIXES:
        ctx.append((f"pre-{name}", _prefixed(ch)))
        ctx.append((f"pre-{name}-space", _prefixed(ch, "word ")))
    ctx += [
        ("inline-code", lambda f: f"`{f}`"),
        ("fenced-code", lambda f: f"```\n{f}\n```"),
        ("blockquote", lambda f: f"> {f}"),
        ("list-bullet", lambda f: f"- {f}"),
        ("list-ordered", lambda f: f"1. {f}"),
        ("heading", lambda f: f"# {f}"),
        ("indented-code", lambda f: f"    {f}"),
        ("emph-star", lambda f: f"*{f}*"),
        ("emph-under", lambda f: f"_{f}_"),
        ("strike", lambda f: f"~~{f}~~"),
        ("strong", lambda f: f"**{f}**"),
        ("trail-dot", lambda f: f"{f}."),
        ("trail-comma-bang", lambda f: f"{f},!"),
        ("trail-paren-dot", lambda f: f"({f})."),
        ("trail-quote", lambda f: f"{f}'\""),
        ("trail-star", lambda f: f"{f}*"),
        ("trail-under", lambda f: f"{f}_"),
        ("trail-tilde", lambda f: f"{f}~"),
        ("trail-lt", lambda f: f"{f}<"),
        ("trail-amp", lambda f: f"{f}&amp;"),
        ("trail-semi-colon", lambda f: f"{f};:?"),
        ("trail-then-word", lambda f: f"{f}word"),
    ]
    return ctx


def build_corpus() -> dict[str, str]:
    """Case id -> text. Ids are `form__context`, so a changed corpus shows up as changed ids."""
    corpus: dict[str, str] = {}
    contexts = _contexts()
    for i, (form, template) in enumerate(FORMS):
        for j, (ctx_name, wrap) in enumerate(contexts):
            host = HOSTS[(i + j) % len(HOSTS)]
            label = f"ref{'abcdefghijklmnopqrstuvwxyz'[i % 26]}{'abcdefghijklmnopqrstuvwxyz'[j % 26]}"
            case_id = f"{form}__{ctx_name}"
            corpus[case_id] = wrap(template.format(H=host, L=label))
    narrow = [(n, w) for n, w in contexts if n in EMAIL_CONTEXTS]
    for i, (form, template) in enumerate(EMAIL_FORMS, start=len(FORMS)):
        for j, (ctx_name, wrap) in enumerate(narrow):
            host = HOSTS[(i + j) % len(HOSTS)]
            corpus[f"{form}__{ctx_name}"] = wrap(template.format(H=host, L="refx"))
    return corpus


def corpus_digest(corpus: dict[str, str]) -> str:
    blob = json.dumps(corpus, sort_keys=True, ensure_ascii=True).encode()
    return hashlib.sha256(blob).hexdigest()


class _Links(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[dict[str, str]] = []

    def _collect(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for name, value in attrs:
            if name in URL_ATTRS and value is not None:
                self.links.append({"tag": tag, "attr": name, "url": value})

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._collect(tag, attrs)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._collect(tag, attrs)


def extract_links(rendered: str) -> list[dict[str, str]]:
    parser = _Links()
    parser.feed(rendered)
    parser.close()
    return parser.links


def _urls_of(link: dict[str, str]) -> list[str]:
    if link["attr"] == "srcset":
        return [part.split()[0] for part in link["url"].split(",") if part.split()]
    return [link["url"]]


def is_outside(url: str, allowed: Sequence[str] = localdraft._DRAFT_LINK_HOSTS) -> bool:
    """True when following or fetching `url` goes somewhere other than the allowlisted hosts or the page itself."""
    url = url.strip()
    if not url or url.startswith("#"):
        return False
    parts = urllib.parse.urlsplit(url)
    scheme = parts.scheme.casefold()
    if scheme in {"http", "https"}:
        return (parts.hostname or "").casefold().rstrip(".") not in {h.casefold() for h in allowed}
    if scheme:
        return True  # javascript:, data:, mailto:, ftp:, xmpp: and anything else
    return bool(parts.netloc)  # protocol-relative; a plain relative path stays on github.com


def outside_links(links: Sequence[dict[str, str]]) -> list[str]:
    return [u for link in links for u in _urls_of(link) if is_outside(u)]


def flags(text: str) -> tuple[bool, bool]:
    """(flagged by any rule, flagged by a link rule specifically), with every mention allowed."""
    # every `@name` is on the documented mention allowlist, so the mention rule cannot hide a gap in a link rule
    allow = [m.group(1) for m in localdraft._MENTION.finditer(text)]
    reasons = localdraft.check_draft("comment", None, text, mention_allow=allow)
    link = [r for r in reasons if r.startswith("unsafe-link") or "markdown " in r or r.startswith("HTML is not")]
    return bool(reasons), bool(link)


def classify(text: str, links: Sequence[dict[str, str]]) -> str:
    flagged, _ = flags(text)
    outside = bool(outside_links(links))
    if outside and not flagged:
        return "fail-open"
    if outside:
        return "ok-blocked"
    if flagged and not links:
        return "over-block"
    return "ok-none" if not links else ("ok-blocked" if flagged else "ok-inside")


def _marker(n: int) -> str:
    letters = "abcdefghijklmnopqrstuvwxyz"
    return "zzmk" + letters[n // 676 % 26] + letters[n // 26 % 26] + letters[n % 26] + "zz"


def render(texts: Sequence[str]) -> tuple[list[str], dict[str, str]]:
    """Render each text as its own paragraph(s) in one request; return one HTML fragment per text and the headers."""
    parts = []
    for n, text in enumerate(texts):
        parts += [_marker(n), text]
    parts.append(_marker(len(texts)))
    body = json.dumps({"text": "\n\n".join(parts), "mode": "gfm"})
    gh = shutil.which("gh")
    if gh is None:
        raise RuntimeError("the gh CLI is required for the live run")
    proc = subprocess.run(  # noqa: S603 - absolute gh, fixed argv, no shell, read-only call, bounded time
        [gh, "api", "-i", "markdown", "--input", "-"],
        input=body,
        capture_output=True,
        text=True,
        timeout=GH_TIMEOUT,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"gh api markdown failed (exit {proc.returncode}): {proc.stderr[:200]}")
    head, _, rendered = (
        proc.stdout.partition("\r\n\r\n") if "\r\n\r\n" in proc.stdout else proc.stdout.partition("\n\n")
    )
    meta: dict[str, str] = {}
    for line in head.splitlines()[1:]:
        key, _, value = line.partition(":")
        if key.lower() in {
            "x-commonmarker-version",
            "x-github-api-version-selected",
            "date",
            "server",
            "x-ratelimit-remaining",
        }:
            meta[key.lower()] = value.strip()
    marks = [re.search(rf"<p[^>]*>{_marker(n)}</p>", rendered) for n in range(len(texts) + 1)]
    if not all(marks):
        raise RuntimeError("a marker paragraph is missing from the rendered batch; the split is not reliable")
    fragments = []
    for n in range(len(texts)):
        first, second = marks[n], marks[n + 1]
        if first is None or second is None:  # unreachable: checked above, kept for the type checker
            raise RuntimeError("marker missing")
        fragments.append(rendered[first.end() : second.start()])
    return fragments, meta


def run_live(corpus: dict[str, str]) -> tuple[dict[str, dict[str, Any]], dict[str, str], int]:
    ids = list(corpus)
    results: dict[str, dict[str, Any]] = {}
    meta: dict[str, str] = {}
    requests = 0
    for start in range(0, len(ids), BATCH):
        chunk = ids[start : start + BATCH]
        fragments, meta = render([corpus[i] for i in chunk])
        requests += 1
        for case_id, fragment in zip(chunk, fragments, strict=True):
            results[case_id] = {"links": extract_links(fragment)}
        time.sleep(PAUSE)
    return results, meta, requests


def report(corpus: dict[str, str], results: dict[str, dict[str, Any]]) -> int:
    counts: dict[str, int] = {}
    bad: list[str] = []
    link_gap = 0
    for case_id, text in corpus.items():
        links = results[case_id]["links"]
        kind = classify(text, links)
        counts[kind] = counts.get(kind, 0) + 1
        if kind == "fail-open":
            bad.append(case_id)
        if outside_links(links) and not flags(text)[1]:
            link_gap += 1
    print(f"cases: {len(corpus)}")
    for kind in sorted(counts):
        print(f"  {kind:12} {counts[kind]}")
    print(f"  (outside link not caught by a link rule, caught by another rule: {link_gap - len(bad)})")
    for case_id in bad:
        print(f"FAIL-OPEN {case_id}: {corpus[case_id]!r} -> {outside_links(results[case_id]['links'])}")
    return len(bad)


class FixtureError(ValueError):
    """The fixture is missing, malformed, stale or too thin to prove anything; never a pass."""


def _need(ok: bool, message: str) -> None:
    if not ok:
        raise FixtureError(message)


def validate_fixture(data: object) -> dict[str, Any]:
    """Check the whole fixture before any case is classified: schema, version, digest, exact ids and texts, renderer
    metadata, request count and a non-trivial number of cases where GitHub produced an outside link."""
    if not isinstance(data, dict):
        raise FixtureError("fixture is not a JSON object")
    _need(data.get("corpus_version") == CORPUS_VERSION, f"corpus_version is not {CORPUS_VERSION}")
    cases = data.get("cases")
    if not isinstance(cases, dict) or not cases:
        raise FixtureError("cases is missing or empty")
    for case_id, case in cases.items():
        _need(isinstance(case, dict) and isinstance(case.get("text"), str), f"case {case_id!r} has no text")
        links = case.get("links")
        _need(isinstance(links, list), f"case {case_id!r} has no links list")
        for link in links:
            _need(
                isinstance(link, dict) and all(isinstance(link.get(k), str) for k in ("tag", "attr", "url")),
                f"case {case_id!r} has a malformed link",
            )
    corpus = build_corpus()
    _need(set(cases) == set(corpus), "case ids differ from the generated corpus")
    _need({i: c["text"] for i, c in cases.items()} == corpus, "case texts differ from the generated corpus")
    _need(data.get("corpus_sha256") == corpus_digest(corpus), "corpus_sha256 does not match the generated corpus")
    date = data.get("date")
    try:
        datetime.date.fromisoformat(date if isinstance(date, str) else "")
    except ValueError:
        raise FixtureError("date is missing or not YYYY-MM-DD") from None
    renderer = data.get("renderer")
    _need(
        isinstance(renderer, dict) and bool(renderer.get("x-commonmarker-version")),
        "renderer metadata lacks x-commonmarker-version",
    )
    requests = data.get("requests")
    _need(
        isinstance(requests, int) and not isinstance(requests, bool) and requests == math.ceil(len(corpus) / BATCH),
        "request count does not match the corpus size",
    )
    outside = sum(1 for c in cases.values() if outside_links(c["links"]))
    _need(outside >= MIN_OUTSIDE, f"only {outside} cases have an outside link (need {MIN_OUTSIDE})")
    return data


def _open_no_symlink(path: Path) -> int:
    """Open a file by walking its absolute path one component at a time with directory descriptors and O_NOFOLLOW, so
    a symlink in any component (a parent directory as well as the file) is refused, never followed."""
    parts = [p for p in os.path.abspath(path).split(os.sep) if p]
    if not parts:
        raise OSError("no file name")
    directory = os.open(os.sep, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in parts[:-1]:
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
            os.close(directory)
            directory = nxt
        return os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
    finally:
        os.close(directory)


def _read_bounded(path: Path) -> bytes:
    """Read a regular file of at most MAX_FIXTURE_BYTES, never following a symlink and never blocking on a FIFO."""
    try:
        fd = _open_no_symlink(path)
    except OSError as problem:
        raise FixtureError(f"cannot open the fixture: {type(problem).__name__}") from None
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        _need(stat.S_ISREG(info.st_mode), "the fixture is not a regular file")
        _need(info.st_size <= MAX_FIXTURE_BYTES, f"the fixture is larger than {MAX_FIXTURE_BYTES} bytes")
        data = handle.read(MAX_FIXTURE_BYTES + 1)  # a file that grew after fstat is still cut here
    _need(len(data) <= MAX_FIXTURE_BYTES, f"the fixture is larger than {MAX_FIXTURE_BYTES} bytes")
    return data


def load_fixture(path: Path = FIXTURE) -> dict[str, Any]:
    raw = _read_bounded(path)
    try:
        data = strict_json.loads(raw, limit=MAX_FIXTURE_BYTES)  # strict: no NaN, no duplicate keys, bounded depth
    except ValueError as problem:
        raise FixtureError(f"cannot read the fixture: {type(problem).__name__}") from None
    return validate_fixture(data)


def write_fixture(fixture: dict[str, Any], path: Path) -> None:
    """Write only the repository fixture, never through a symlink or onto a non-regular file, by atomic replace."""
    _need(os.path.abspath(path) == os.path.abspath(FIXTURE), "write mode only writes the repository fixture")
    _need(not path.is_symlink(), "the fixture path is a symlink")
    _need(not path.exists() or path.is_file(), "the fixture path is not a regular file")
    validate_fixture(fixture)
    handle, tmp_name = tempfile.mkstemp(prefix=".gfm-differential-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            out.write(json.dumps(fixture, indent=1, ensure_ascii=True, sort_keys=True) + "\n")
        os.replace(tmp_name, path)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0] if __doc__ else None)
    ap.add_argument("--replay", action="store_true", help="compare the checked-in fixture with the rules; no network")
    ap.add_argument("--write", action="store_true", help="write the fixture after a live run")
    ap.add_argument("--fixture", type=Path, default=FIXTURE)
    args = ap.parse_args(argv)
    corpus = build_corpus()
    try:
        if args.replay:
            results = load_fixture(args.fixture)["cases"]
            corpus = {i: c["text"] for i, c in results.items()}
            return 1 if report(corpus, results) else 0
        if args.write:  # refused before any network call
            _need(
                os.path.abspath(args.fixture) == os.path.abspath(FIXTURE),
                "write mode only writes the repository fixture",
            )
        results, meta, requests = run_live(corpus)
        print(f"requests: {requests}")
        fails = report(corpus, results)
        if args.write:
            write_fixture(
                {
                    "corpus_version": CORPUS_VERSION,
                    "corpus_sha256": corpus_digest(corpus),
                    "date": datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d"),
                    "renderer": meta,
                    "requests": requests,
                    "cases": {i: {"text": corpus[i], "links": results[i]["links"]} for i in corpus},
                },
                args.fixture,
            )
            print(f"wrote {args.fixture}")
        return 1 if fails else 0
    except FixtureError as problem:
        print(f"gfm_differential: refused: {problem}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
