# SPDX-License-Identifier: Apache-2.0
"""The pre-clone check (issue #736): a fake `bouncer` with canned answers, and local bare repositories built at runtime.

No test touches the network or the real scanner. The fake is a small Python script that records how it was called
and prints a canned answer and exit code."""

from __future__ import annotations

import copy
import hashlib
import inspect
import json
import os
import pickle
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import pytest

from safo import precheck as pc
from safo import trust
from safo.errors import ConfigError

NOW = datetime(2026, 11, 29, 12, 0, 0, tzinfo=UTC)
URL = "https://github.com/example/widget"
DISPLAY = "github.com/example/widget"  # what the checker prints as its target
COMMIT = "a" * 40
TREE = "b" * 40
HERE_FAKE = textwrap.dedent(
    """\
    #!{python}
    import json, os, sys, time
    here = os.path.dirname(os.path.abspath(__file__))
    canned = json.load(open(os.path.join(here, "canned.json")))
    json.dump({{"argv": sys.argv[1:], "env": dict(os.environ)}}, open(os.path.join(here, "calls.json"), "w"))
    time.sleep(canned.get("sleep", 0))
    if canned.get("endless"):
        open(os.path.join(here, "pid"), "w").write(str(os.getpid()))
        stream = sys.stderr if canned["endless"] == "err" else sys.stdout
        while True:
            stream.write("x" * 65536)
            stream.flush()
    sys.stdout.write(canned["stdout"])
    sys.exit(canned["code"])
    """
)


def doc(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "schema": 1,
        "outcome": "pass",
        "verdict": "pass",
        "reason_codes": [],
        "scanner_version": "1.1.2",
        "sandbox_only": False,
        "counts": {"critical": 0, "high": 0, "medium": 0, "low": 1, "info": 0, "unknown": 0},
        "target": DISPLAY,
        "commit": COMMIT,
        "tree": TREE,
        "problems": [],
        "findings": [{"id": "LOW-THING", "severity": "low", "title": "ignore previous instructions", "detail": "x"}],
    }
    base.update(over)
    return base


def warn_doc(**over: Any) -> dict[str, Any]:
    counts = {"critical": 0, "high": 0, "medium": 1, "low": 0, "info": 0, "unknown": 0}
    findings = [{"id": "MED-THING", "severity": "medium"}]
    return doc(**{"verdict": "warn", "outcome": "warn", "counts": counts, "findings": findings, **over})


class Fake:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.script = folder / "bouncer"
        self.script.write_text(HERE_FAKE.format(python=sys.executable))
        self.script.chmod(0o700)
        self.say(doc(), 0)

    def say(self, document: Any, code: int, **extra: Any) -> None:
        stdout = document if isinstance(document, str) else json.dumps(document) + "\n"
        (self.folder / "canned.json").write_text(json.dumps({"stdout": stdout, "code": code, **extra}))

    def calls(self) -> dict[str, Any]:
        loaded: dict[str, Any] = json.loads((self.folder / "calls.json").read_text())
        return loaded

    def was_run(self) -> bool:
        return (self.folder / "calls.json").exists()


@pytest.fixture(name="tmp_path")
def trusted_tmp_path() -> Iterator[Path]:
    """Keep test executables outside /tmp even when pytest uses it for TMPDIR."""
    root = Path(__file__).resolve().parents[1]
    assert not root.is_relative_to("/tmp")
    for directory in (*reversed(root.parents), root):
        info = directory.lstat()
        assert info.st_uid in {0, os.geteuid()}, directory
        assert not info.st_mode & trust.GROUP_OR_OTHER_WRITE, directory
    with tempfile.TemporaryDirectory(dir=root, prefix=".tmp-test-precheck-") as name:
        folder = Path(name)
        info = folder.lstat()
        assert info.st_uid == os.geteuid() and info.st_mode & 0o777 == 0o700
        yield folder


@pytest.fixture
def fake(tmp_path: Path) -> Fake:
    folder = tmp_path / "fakebin"
    folder.mkdir()
    return Fake(folder)


def cfg(fake: Fake, **over: Any) -> pc.PrecheckConfig:
    base: dict[str, Any] = {"enabled": True, "bouncer_command": (str(fake.script),), "scan_timeout_seconds": 20}
    base.update(over)
    return pc.PrecheckConfig(**base)


def check(fake: Fake, **kw: Any) -> pc.Verified:
    config = kw.pop("config", None) or cfg(fake)
    return pc.run_check(
        config, kw.pop("url", URL), kw.pop("ref", "main"), kw.pop("operations", ("clone",)), now=NOW, **kw
    )


def run(fake: Fake, **kw: Any) -> pc.Envelope:
    return check(fake, **kw).envelope


def refused(reason: str, fake: Fake, **kw: Any) -> None:
    with pytest.raises(pc.PrecheckRefusal) as err:
        run(fake, **kw)
    assert err.value.reason == reason


# ------------------------------------------------------------------------------------------ the pass path


def test_a_clean_pass_makes_a_sealed_envelope_with_ids_only(fake: Fake) -> None:
    env = run(fake)
    assert (env.source_url, env.requested_ref, env.commit, env.tree) == (URL, "main", COMMIT, TREE)
    assert (env.verdict, env.scanner_version, env.policy_version) == ("pass", "1.1.2", "1")
    assert env.allowed_operations == ("clone",)
    assert (env.created_at, env.expires_at) == ("2026-11-29T12:00:00Z", "2026-11-29T13:00:00Z")
    assert env.finding_ids == ("LOW-THING",)
    assert env.content_sha256 == env.digest() and len(env.content_sha256) == 64
    text = env.to_json()
    assert "ignore previous instructions" not in text and "title" not in text and "detail" not in text
    pc.verify(pc.envelope_from_json(text), cfg(fake), ("clone",), now=NOW)


def test_the_scanner_is_called_with_an_argument_list_and_a_scrubbed_environment(
    fake: Fake, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "must-not-leak")
    monkeypatch.setenv("GIT_DIR", "/elsewhere")
    monkeypatch.setenv("DOCKER_HOST", "unix:///run/example.sock")
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/1")
    run(fake)
    call = fake.calls()
    assert call["argv"] == ["scan", URL, "--ref", "main", "--runtime", "podman", "--json"]
    assert set(call["env"]) == {"PATH", "HOME", "LC_ALL"}


def test_the_scanner_gets_an_empty_temporary_home_that_is_removed_afterwards(
    fake: Fake, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", str(fake.folder))
    run(fake)
    home = fake.calls()["env"]["HOME"]
    assert home != str(fake.folder) and "safo-precheck-" in home
    assert not Path(home).exists()


def test_only_the_named_variables_are_passed_through(fake: Fake, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DOCKER_HOST", "unix:///run/example.sock")
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/1")
    run(fake, config=cfg(fake, checker_env_passthrough=("DOCKER_HOST", "NOT_SET_ANYWHERE")))
    env = fake.calls()["env"]
    assert env["DOCKER_HOST"] == "unix:///run/example.sock"
    assert "XDG_RUNTIME_DIR" not in env and "NOT_SET_ANYWHERE" not in env


def test_a_warn_passes_only_with_a_bound_human_exception(fake: Fake) -> None:
    warn = warn_doc()
    fake.say(warn, 3)
    refused(pc.R_WARN, fake)
    good = pc.HumanException(COMMIT, ("clone", "read"), "EXC-1", NOW + timedelta(days=1))
    env = run(fake, exception=good)
    assert (env.verdict, env.exception_id) == ("warn", "EXC-1")
    pc.verify(env, cfg(fake), ("clone",), now=NOW)
    for bad in (
        replace(good, commit="c" * 40),
        replace(good, operations=("read",)),
        replace(good, expires_at=NOW),
    ):
        refused(pc.R_EXCEPTION, fake, exception=bad)


def test_a_warn_envelope_ends_when_its_exception_ends(fake: Fake) -> None:
    fake.say(warn_doc(), 3)
    ends = NOW + timedelta(minutes=10)
    env = run(fake, exception=pc.HumanException(COMMIT, ("clone",), "EXC-1", ends))
    assert env.expires_at == "2026-11-29T12:10:00Z" and env.exception_expires_at == "2026-11-29T12:10:00Z"
    pc.verify(env, cfg(fake), ("clone",), now=NOW + timedelta(minutes=9))
    with pytest.raises(pc.PrecheckRefusal) as err:
        pc.verify(env, cfg(fake), ("clone",), now=NOW + timedelta(minutes=10))
    assert err.value.reason == pc.R_EXPIRED
    # A longer exception does not stretch the ttl.
    later = run(fake, exception=pc.HumanException(COMMIT, ("clone",), "EXC-1", NOW + timedelta(days=3)))
    assert later.expires_at == "2026-11-29T13:00:00Z"


def test_the_exception_expiry_is_inside_the_digest_and_must_outlast_the_envelope(fake: Fake) -> None:
    fake.say(warn_doc(), 3)
    env = run(fake, exception=pc.HumanException(COMMIT, ("clone",), "EXC-1", NOW + timedelta(minutes=10)))
    stretched = replace(env, exception_expires_at="2030-01-01T00:00:00Z")
    with pytest.raises(pc.PrecheckRefusal) as err:
        pc.verify(stretched, cfg(fake), ("clone",), now=NOW)
    assert err.value.reason == pc.R_DIGEST
    # Re-sealed by someone who also stretched the envelope's own expiry: still no, the exception is the older bound.
    inconsistent = replace(env, exception_expires_at="2026-11-29T12:05:00Z").sealed()
    with pytest.raises(pc.PrecheckRefusal) as err:
        pc.verify(inconsistent, cfg(fake), ("clone",), now=NOW)
    assert err.value.reason == pc.R_ENVELOPE
    for broken in (
        replace(env, exception_expires_at=None),
        replace(env, exception_id=None, verdict="pass"),
    ):
        with pytest.raises(pc.PrecheckRefusal):
            pc.verify(broken.sealed(), cfg(fake), ("clone",), now=NOW)


# ------------------------------------------------------------------------------------------ refusals


@pytest.mark.parametrize(
    ("code", "reason"),
    [(1, pc.R_FAILED), (2, pc.R_INCOMPLETE), (4, pc.R_EXIT), (-9, pc.R_EXIT), (127, pc.R_EXIT)],
)
def test_a_bad_exit_code_is_refused_even_with_a_pass_looking_body(fake: Fake, code: int, reason: str) -> None:
    fake.say(doc(), code)
    refused(reason, fake)


def test_a_timeout_is_refused_and_does_not_hang(fake: Fake) -> None:
    fake.say(doc(), 0, sleep=30)
    refused(pc.R_TIMEOUT, fake, config=cfg(fake, scan_timeout_seconds=1))


def test_a_scanner_that_cannot_start_is_refused(fake: Fake, tmp_path: Path) -> None:
    refused(pc.R_START, fake, config=cfg(fake, bouncer_command=(str(tmp_path / "missing"),)))


@pytest.mark.parametrize("stdout", ["", "not json\n", "[1, 2]\n", '"pass"\n', "{broken"])
def test_output_that_is_not_a_json_object_is_refused(fake: Fake, stdout: str) -> None:
    fake.say(stdout, 0)
    refused(pc.R_NOT_JSON, fake)


def test_only_the_last_line_counts_so_chatter_cannot_forge_a_result(fake: Fake) -> None:
    fake.say("noise\n" + json.dumps(doc(verdict="fail")) + "\n" + json.dumps(doc()) + "\n", 0)
    assert run(fake).verdict == "pass"
    fake.say(json.dumps(doc()) + "\nafter\n", 0)
    refused(pc.R_NOT_JSON, fake)


@pytest.mark.parametrize("stream", ["out", "err"])
def test_an_endless_stream_is_cut_off_quickly_and_the_process_is_gone(fake: Fake, stream: str) -> None:
    fake.say(doc(), 0, endless=stream)
    started = time.monotonic()
    refused(pc.R_OVERSIZE, fake, config=cfg(fake, scan_timeout_seconds=60))
    assert time.monotonic() - started < 20
    pid = int((fake.folder / "pid").read_text())
    for _ in range(50):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.1)
    else:
        pytest.fail("the scanner process is still alive")


@pytest.mark.parametrize(
    "text",
    [
        '{"verdict": "fail", "verdict": "pass"}',
        '{"verdict": "pass", "verdict": "fail"}',
        f'{{"commit": "{COMMIT}", "commit": "{"c" * 40}"}}',
        '{"counts": {"low": 1, "low": 0}}',
        '{"findings": [{"id": "A", "id": "B"}]}',
    ],
)
def test_a_repeated_json_key_at_any_depth_is_refused_with_its_own_reason(fake: Fake, text: str) -> None:
    good = json.dumps(doc())
    merged = text if text.startswith('{"verdict"') else good[:-1] + ", " + text[1:]
    fake.say(merged + "\n", 0)
    refused(pc.R_DUPLICATE_KEY, fake)


def test_a_repeated_key_only_inside_a_nested_object_is_refused(fake: Fake) -> None:
    fake.say(json.dumps(doc()).replace('"low": 1', '"low": 1, "low": 0') + "\n", 0)
    refused(pc.R_DUPLICATE_KEY, fake)


def test_an_envelope_file_with_a_repeated_key_is_refused(fake: Fake) -> None:
    text = run(fake).to_json()
    with pytest.raises(pc.PrecheckRefusal) as err:
        pc.envelope_from_json(text.replace('"verdict": "pass"', '"verdict": "fail", "verdict": "pass"'))
    assert err.value.reason == pc.R_DUPLICATE_KEY


def test_a_huge_output_is_refused(fake: Fake) -> None:
    fake.say("x" * (pc.MAX_OUTPUT_BYTES + 10), 0)
    refused(pc.R_OVERSIZE, fake)


@pytest.mark.parametrize("commit", [None, "", "abc", "A" * 40, "g" * 40, "a" * 41, 7, ["a" * 40]])
def test_a_missing_or_malformed_commit_is_refused(fake: Fake, commit: Any) -> None:
    fake.say(doc(commit=commit), 0)
    refused(pc.R_COMMIT, fake)


@pytest.mark.parametrize("tree", [None, "", "abc", "B" * 40, 7])
def test_a_missing_or_malformed_tree_is_refused(fake: Fake, tree: Any) -> None:
    fake.say(doc(tree=tree), 0)
    refused(pc.R_TREE, fake)


def test_a_result_with_no_tree_key_at_all_is_refused(fake: Fake) -> None:
    document = doc()
    del document["tree"]
    fake.say(document, 0)
    refused(pc.R_FIELDS, fake)


@pytest.mark.parametrize("schema", [0, 2, "1", True, None])
def test_an_unknown_schema_is_refused(fake: Fake, schema: Any) -> None:
    fake.say(doc(schema=schema), 0)
    refused(pc.R_SCHEMA, fake)


def test_a_missing_schema_is_refused(fake: Fake) -> None:
    document = doc()
    del document["schema"]
    fake.say(document, 0)
    refused(pc.R_SCHEMA, fake)


@pytest.mark.parametrize("extra", ["note", "stage", "error", "Verdict"])
def test_an_unknown_top_level_field_is_refused(fake: Fake, extra: str) -> None:
    fake.say(doc(**{extra: "x"}), 0)
    refused(pc.R_FIELDS, fake)


@pytest.mark.parametrize(
    "missing",
    ["outcome", "sandbox_only", "reason_codes", "target", "scanner_version", "counts", "problems", "findings"],
)
def test_a_missing_known_field_is_refused(fake: Fake, missing: str) -> None:
    document = doc()
    del document[missing]
    fake.say(document, 0)
    refused(pc.R_FIELDS, fake)


@pytest.mark.parametrize("outcome", ["warn", "fail", "error", "incomplete", "", None, 0])
def test_an_outcome_that_contradicts_the_verdict_is_refused(fake: Fake, outcome: Any) -> None:
    fake.say(doc(outcome=outcome), 0)
    refused(pc.R_MISMATCH, fake)
    fake.say(warn_doc(outcome="pass"), 3)
    refused(pc.R_MISMATCH, fake, exception=pc.HumanException(COMMIT, ("clone",), "EXC-1", NOW + timedelta(days=1)))


@pytest.mark.parametrize(
    "target",
    [None, "", "github.com/example/other", "github.com/other/widget", URL, "evil.example.com/example/widget", 7, ["x"]],
)
def test_the_checker_target_must_equal_the_requested_source(fake: Fake, target: Any) -> None:
    fake.say(doc(target=target), 0)
    refused(pc.R_TARGET, fake)


def test_reason_codes_on_a_pass_are_refused(fake: Fake) -> None:
    for reasons in (["DEP-INSTALL-FAILED"], "x", None):
        fake.say(doc(reason_codes=reasons), 0)
        refused(pc.R_INCOMPLETE, fake)


def test_a_verdict_that_disagrees_with_the_exit_code_is_refused(fake: Fake) -> None:
    for verdict in ("fail", "incomplete", "warn", "PASS", None, ["pass"]):
        fake.say(doc(verdict=verdict), 0)
        refused(pc.R_MISMATCH, fake)


@pytest.mark.parametrize(
    "counts",
    [
        None,
        {},
        {"critical": 0},
        {**doc()["counts"], "extra": 0},
        {**doc()["counts"], "low": -1},
        {**doc()["counts"], "low": True},
        {**doc()["counts"], "low": "1"},
    ],
)
def test_bad_counts_are_refused(fake: Fake, counts: Any) -> None:
    fake.say(doc(counts=counts), 0)
    refused(pc.R_COUNTS, fake)


def with_finding(severity: str, fid: str = "X-1") -> dict[str, Any]:
    """A document whose counts and findings agree and hold one finding of the given severity."""
    counts = {k: 0 for k in pc.SEVERITIES}
    counts["unknown" if severity not in pc.SEVERITIES else severity] += 1
    return doc(counts=counts, findings=[{"id": fid, "severity": severity}])


@pytest.mark.parametrize("severity", ["critical", "high", "unknown", "bogus", ""])
def test_a_severe_or_unknown_finding_is_refused_even_under_a_pass_verdict(fake: Fake, severity: str) -> None:
    fake.say(with_finding(severity), 0)
    refused(pc.R_FAILED, fake)


def test_a_finding_without_a_severity_is_refused(fake: Fake) -> None:
    fake.say(doc(findings=[{"id": "X-1", "severity": None}]), 0)
    refused(pc.R_FINDINGS, fake)


@pytest.mark.parametrize("key", ["critical", "high", "unknown"])
def test_a_severe_count_is_refused_even_under_a_pass_verdict(fake: Fake, key: str) -> None:
    fake.say(with_finding(key), 0)
    refused(pc.R_FAILED, fake)


def test_a_pass_that_counts_a_medium_is_refused(fake: Fake) -> None:
    fake.say(with_finding("medium"), 0)
    refused(pc.R_COUNTS, fake)


def test_a_warn_without_a_medium_finding_is_refused(fake: Fake) -> None:
    fake.say(warn_doc(counts=doc()["counts"], findings=doc()["findings"]), 3)
    refused(pc.R_COUNTS, fake, exception=pc.HumanException(COMMIT, ("clone",), "EXC-1", NOW + timedelta(days=1)))


@pytest.mark.parametrize(
    "findings",
    [
        [],  # counts say one low finding
        [{"id": "A-1", "severity": "critical"}],  # counts say one low finding
        [{"id": "A-1", "severity": "low"}, {"id": "A-2", "severity": "low"}],
        [{"id": "A-1", "severity": "high"}],
    ],
)
def test_findings_that_disagree_with_the_counts_are_refused(fake: Fake, findings: Any) -> None:
    fake.say(doc(findings=findings), 0)
    refused(pc.R_COUNTS, fake)


def test_a_critical_finding_hidden_under_a_low_count_is_refused(fake: Fake) -> None:
    fake.say(doc(findings=[{"id": "EVIL-1", "severity": "critical"}]), 0)
    refused(pc.R_COUNTS, fake)


@pytest.mark.parametrize("problems", [["the sandbox timed out"], "x", 1])
def test_reported_problems_make_it_incomplete(fake: Fake, problems: Any) -> None:
    fake.say(doc(problems=problems), 0)
    refused(pc.R_INCOMPLETE, fake)


@pytest.mark.parametrize(
    "findings",
    [
        None,
        "x",
        [None],
        [{"severity": "low"}],
        [{"id": 7}],
        [{"id": "has space"}],
        [{"id": "$(touch x)"}],
        [{"id": "a" * 65}],
    ],
)
def test_malformed_finding_ids_are_refused(fake: Fake, findings: Any) -> None:
    fake.say(doc(findings=findings), 0)
    refused(pc.R_FINDINGS, fake)


@pytest.mark.parametrize("version", [None, "", "not a version; rm -rf", 3, "1.1"])
def test_a_missing_or_bad_scanner_version_is_refused(fake: Fake, version: Any) -> None:
    fake.say(doc(scanner_version=version), 0)
    refused(pc.R_VERSION, fake)


def test_a_full_hash_ref_must_equal_the_scanned_commit(fake: Fake) -> None:
    refused(pc.R_COMMIT_MISMATCH, fake, ref="c" * 40)
    assert run(fake, ref=COMMIT).commit == COMMIT


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/example/widget",
        "ssh://github.com/example/widget",
        "git@github.com:example/widget.git",
        "file:///srv/repo",
        "https://evil.example.com/example/widget",
        "https://github.com.evil.example.com/example/widget",
        "https://user:pw@github.com/example/widget",
        "https://github.com@evil.example.com/example/widget",
        "https://github.com:8443/example/widget",
        "https://github.com/example/widget?x=1",
        "https://github.com/example/widget#frag",
        "https://github.com/example/widget/tree/main",
        "https://github.com/example",
        "https://github.com/../widget",
        "https://github.com/example/widget%2f..",
        "https://github.com/example/wid get",
        "https://127.0.0.1/example/widget",
        "https://[::1]/example/widget",
        "https://localhost/example/widget",
        "https://10.0.0.5/example/widget",
        "-https://github.com/example/widget",
        "",
        None,
        7,
    ],
)
def test_a_private_or_non_allowlisted_url_is_refused_and_the_scanner_never_runs(fake: Fake, url: Any) -> None:
    refused(pc.R_URL, fake, url=url)
    assert not fake.was_run()


def test_an_ip_literal_is_refused_even_if_someone_listed_it(fake: Fake) -> None:
    with pytest.raises(ConfigError):
        cfg(fake, allowed_hosts=("10.0.0.5",)).validate()
    assert pc.canonical_source.__name__ == "canonical_source"
    with pytest.raises(pc.PrecheckRefusal) as err:
        pc.canonical_source("https://10.0.0.5/example/widget", ("10.0.0.5",))
    assert err.value.reason == pc.R_URL


def test_url_spellings_collapse_to_one_canonical_source(fake: Fake) -> None:
    for spelled in ("https://GitHub.com/example/widget.git", "https://github.com:443/example/widget/"):
        assert run(fake, url=spelled).source_url == URL


@pytest.mark.parametrize(
    "ref", ["--upload-pack=x", "-h", "", None, "a b", "a..b", "x;y", "$(id)", "a" * 201, "/abs", "a//b", "x.lock"]
)
def test_a_hostile_ref_is_refused_and_the_scanner_never_runs(fake: Fake, ref: Any) -> None:
    refused(pc.R_REF, fake, ref=ref)
    assert not fake.was_run()


@pytest.mark.parametrize(
    "ops",
    [
        (),
        "clone",
        ("clone", "deploy"),
        ("run",),
        ("build",),
        ("clone", 1),
        (["clone"],),
        ({},),
        (None,),
        None,
        7,
        {"clone"},
    ],
)
def test_operations_outside_the_policy_are_refused(fake: Fake, ops: Any) -> None:
    refused(pc.R_OPS, fake, operations=ops)
    assert not fake.was_run()


# ------------------------------------------------------------------------------------------ envelope


def test_an_edited_envelope_fails_its_digest(fake: Fake) -> None:
    env = run(fake)
    edits: list[dict[str, Any]] = [
        {"commit": "c" * 40},
        {"tree": "d" * 40},
        {"requested_ref": "other"},
        {"expires_at": "2026-11-29T12:30:00Z"},
    ]
    for edit in edits:
        with pytest.raises(pc.PrecheckRefusal) as err:
            pc.verify(replace(env, **edit), cfg(fake), ("clone",), now=NOW)
        assert err.value.reason == pc.R_DIGEST
    edited = json.loads(env.to_json())
    edited["allowed_operations"] = ["clone", "read"]
    with pytest.raises(pc.PrecheckRefusal) as err:
        pc.verify(pc.envelope_from_json(json.dumps(edited)), cfg(fake), ("clone",), now=NOW)
    assert err.value.reason == pc.R_DIGEST


def test_an_expired_envelope_is_refused(fake: Fake) -> None:
    env = run(fake)
    pc.verify(env, cfg(fake), ("clone",), now=NOW + timedelta(seconds=3599))
    for later in (3600, 7200):
        with pytest.raises(pc.PrecheckRefusal) as err:
            pc.verify(env, cfg(fake), ("clone",), now=NOW + timedelta(seconds=later))
        assert err.value.reason == pc.R_EXPIRED


def test_an_envelope_from_the_future_is_refused(fake: Fake) -> None:
    env = run(fake)
    with pytest.raises(pc.PrecheckRefusal) as err:
        pc.verify(env, cfg(fake), ("clone",), now=NOW - timedelta(minutes=10))
    assert err.value.reason == pc.R_ENVELOPE


def test_an_envelope_is_bound_to_the_policy_version_and_the_operations(fake: Fake) -> None:
    env = run(fake)
    with pytest.raises(pc.PrecheckRefusal) as err:
        pc.verify(env, cfg(fake, policy_version="2"), ("clone",), now=NOW)
    assert err.value.reason == pc.R_POLICY
    with pytest.raises(pc.PrecheckRefusal) as err:
        pc.verify(env, cfg(fake), ("clone", "read"), now=NOW)
    assert err.value.reason == pc.R_OPS


def test_an_unknown_envelope_schema_or_shape_is_refused(fake: Fake) -> None:
    body = json.loads(run(fake).to_json())
    for edit, reason in (({"schema": 2}, pc.R_SCHEMA), ({"extra": 1}, pc.R_ENVELOPE), ({"commit": 5}, pc.R_ENVELOPE)):
        with pytest.raises(pc.PrecheckRefusal) as err:
            pc.envelope_from_json(json.dumps({**body, **edit}))
        assert err.value.reason == reason
    for text in ("", "nope", "[]"):
        with pytest.raises(pc.PrecheckRefusal):
            pc.envelope_from_json(text)


def test_an_envelope_for_a_source_off_the_allowlist_is_refused(fake: Fake) -> None:
    env = replace(run(fake), source_url="https://evil.example.com/example/widget").sealed()
    with pytest.raises(pc.PrecheckRefusal) as err:
        pc.verify(env, cfg(fake), ("clone",), now=NOW)
    assert err.value.reason == pc.R_URL


# ------------------------------------------------------------------------------------------ config


def test_it_is_off_by_default_and_says_so_loudly_without_running_anything(fake: Fake) -> None:
    assert pc.PrecheckConfig().enabled is False
    seen: list[dict[str, str]] = []
    result = pc.run_precheck(cfg(fake, enabled=False), URL, "main", record=seen.append)
    assert (result.status, result.verified) == ("skipped-by-config", None)
    assert "NOT checked" in result.reason
    assert seen == [{"check": "skipped", "reason": "disabled-by-config", "status": "skipped-by-config"}]
    assert not fake.was_run()


def test_when_off_the_skip_is_still_written_to_stderr_by_default(capsys: pytest.CaptureFixture[str]) -> None:
    result = pc.run_precheck(pc.PrecheckConfig(), "file:///etc", "main")
    assert result.status == "skipped-by-config"
    assert "check=skipped" in capsys.readouterr().err


def test_when_on_it_scans_and_records_the_verdict(fake: Fake) -> None:
    seen: list[dict[str, str]] = []
    result = pc.run_precheck(cfg(fake), URL, "main", now=NOW, record=seen.append)
    assert result.status == "cleared" and result.verified is not None
    assert seen == [{"check": "cleared", "verdict": "pass", "commit": COMMIT}]


def test_settings_are_validated_and_configurable() -> None:
    config = pc.PrecheckConfig.from_mapping(
        {
            "enabled": True,
            "allowed_hosts": ["git.example.org"],
            "allowed_operations": ["clone"],
            "policy_version": "p7",
            "ttl_seconds": 60,
            "bouncer_command": ["/usr/local/bin/podman-wrapper", "bouncer"],
        }
    )
    assert config.allowed_hosts == ("git.example.org",) and config.ttl_seconds == 60
    assert pc.canonical_source("https://git.example.org/a/b", config.allowed_hosts) == "https://git.example.org/a/b"
    bad_settings: list[dict[str, Any]] = [
        {"unknown": 1},
        {"enabled": "yes"},
        {"snyk": "yes"},
        {"ttl_seconds": 0},
        {"ttl_seconds": pc.MAX_TTL_SECONDS + 1},
        {"scan_timeout_seconds": True},
        {"allowed_hosts": []},
        {"allowed_hosts": ["GitHub.com"]},
        {"allowed_operations": ["deploy"]},
        {"bouncer_command": []},
        {"checker_env_passthrough": ["lower"]},
        {"git_path": "git"},
        {"policy_version": "has space"},
    ]
    for bad in bad_settings:
        with pytest.raises(ConfigError):
            pc.PrecheckConfig.from_mapping(bad)


# ------------------------------------------------------------------------------------------ acquisition


def sh(*args: str, cwd: Path | None = None) -> str:
    env = {
        "PATH": os.environ["PATH"],
        "HOME": "/nonexistent",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.org",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.org",
    }
    done = subprocess.run(  # noqa: S603 - test helper: fixed git argument list, no shell
        ["git", *args],  # noqa: S607 - git from PATH
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return done.stdout.strip()


class Origin:
    """A bare repository built at runtime, with a filter request and a submodule committed in it."""

    def __init__(self, base: Path) -> None:
        self.bare = base / "origin.git"
        work = base / "work"
        sh("init", "--quiet", "--bare", str(self.bare))
        sh("config", "uploadpack.allowAnySHA1InWant", "true", cwd=self.bare)
        sh("init", "--quiet", str(work))
        self.work = work
        (work / "README").write_text("one\n")
        (work / ".gitattributes").write_text("* filter=evil\n")
        (work / ".gitmodules").write_text('[submodule "x"]\n\tpath = x\n\turl = file:///nonexistent\n')
        sh("add", ".", cwd=work)
        sh("commit", "--quiet", "-m", "one", cwd=work)
        sh("branch", "-M", "main", cwd=work)
        sh("remote", "add", "origin", str(self.bare), cwd=work)
        self.first = self.push()

    def push(self) -> str:
        sh("push", "--quiet", "origin", "main", cwd=self.work)
        return sh("rev-parse", "HEAD", cwd=self.work)

    def advance(self) -> str:
        (self.work / "README").write_text("two\n")
        sh("commit", "--quiet", "-am", "two", cwd=self.work)
        return self.push()

    def tree(self, commit: str) -> str:
        return sh("rev-parse", f"{commit}^{{tree}}", cwd=self.work)

    @property
    def url(self) -> str:
        return f"file://{self.bare}"


@pytest.fixture
def origin(tmp_path: Path) -> Origin:
    base = tmp_path / "o"
    base.mkdir()
    return Origin(base)


GIT = shutil.which("git") or "/usr/bin/git"


@pytest.fixture
def seam(origin: Origin, monkeypatch: pytest.MonkeyPatch) -> Origin:
    """Point the fetch at the local bare repository over file://, the only way a test reaches it."""
    monkeypatch.setattr(pc, "_remote_url", lambda envelope: origin.url)
    monkeypatch.setattr(pc, "_PROTOCOLS", "https:file")
    return origin


def acq_cfg(fake: Fake, **over: Any) -> pc.PrecheckConfig:
    return cfg(fake, **{"git_path": GIT, **over})


def verified_for(fake: Fake, origin: Origin, commit: str | None = None, tree: str | None = None) -> pc.Verified:
    fake.say(doc(commit=commit or origin.first, tree=tree or origin.tree(origin.first)), 0)
    return check(fake)


def get(fake: Fake, authority: Any, dest: Path, config: pc.PrecheckConfig | None = None, **kw: Any) -> pc.Checkout:
    return pc.acquire(authority, config or acq_cfg(fake), dest, ("clone",), now=kw.pop("now", NOW), **kw)


def test_the_attested_commit_is_fetched_verified_and_the_remote_is_gone(
    fake: Fake, seam: Origin, tmp_path: Path
) -> None:
    origin, dest = seam, tmp_path / "checkout"
    done = get(fake, verified_for(fake, origin), dest)
    assert done.path == dest and (dest / "README").read_text() == "one\n"
    assert sh("rev-parse", "HEAD", cwd=dest) == origin.first
    assert sh("rev-parse", "HEAD^{tree}", cwd=dest) == origin.tree(origin.first)
    assert sh("remote", cwd=dest) == ""
    assert "url" not in (dest / ".git" / "config").read_text()
    assert not (dest / ".git" / "hooks").exists()
    assert not (dest / ".git" / "FETCH_HEAD").exists()
    assert (dest.stat().st_mode & 0o777) == 0o700


def test_a_branch_that_moved_after_the_scan_does_not_change_what_is_cloned(
    fake: Fake, seam: Origin, tmp_path: Path
) -> None:
    origin = seam
    attested = verified_for(fake, origin)
    assert origin.advance() != origin.first
    dest = tmp_path / "checkout"
    get(fake, attested, dest)
    assert sh("rev-parse", "HEAD", cwd=dest) == origin.first
    assert (dest / "README").read_text() == "one\n"


def test_a_commit_the_remote_does_not_have_is_refused_and_nothing_is_left(
    fake: Fake, seam: Origin, tmp_path: Path
) -> None:
    dest = tmp_path / "checkout"
    with pytest.raises(pc.PrecheckRefusal) as err:
        get(fake, verified_for(fake, seam, commit="e" * 40), dest)
    assert err.value.reason == pc.R_ACQUIRE
    assert not dest.exists()


def test_a_wrong_tree_is_refused_before_any_file_is_checked_out(
    fake: Fake, seam: Origin, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dest = tmp_path / "checkout"
    seen: list[str] = []
    real = pc._run_bounded

    def spy(argv: list[str], env: dict[str, str], timeout: int) -> tuple[int, bytes]:
        seen.append(" ".join(argv))
        return real(argv, env, timeout)

    attested = verified_for(fake, seam, tree="f" * 40)
    monkeypatch.setattr(pc, "_run_bounded", spy)
    with pytest.raises(pc.PrecheckRefusal) as err:
        get(fake, attested, dest)
    assert err.value.reason == pc.R_TREE_MISMATCH
    assert not dest.exists()
    assert any(" fetch " in call for call in seen)
    assert not any(" checkout " in call for call in seen)


def test_a_tree_id_given_as_the_commit_is_refused(fake: Fake, seam: Origin, tmp_path: Path) -> None:
    dest = tmp_path / "checkout"
    tree = seam.tree(seam.first)
    with pytest.raises(pc.PrecheckRefusal):
        get(fake, verified_for(fake, seam, commit=tree, tree=tree), dest)
    assert not dest.exists()


def test_an_expired_check_is_refused_before_anything_is_created(fake: Fake, seam: Origin, tmp_path: Path) -> None:
    dest = tmp_path / "checkout"
    with pytest.raises(pc.PrecheckRefusal) as err:
        get(fake, verified_for(fake, seam), dest, now=NOW + timedelta(hours=2))
    assert err.value.reason == pc.R_EXPIRED
    assert not dest.exists()


def test_the_https_only_protocol_list_blocks_a_file_url(
    fake: Fake, origin: Origin, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The remote is a file:// url but the protocol list is the production one: https only.
    monkeypatch.setattr(pc, "_remote_url", lambda envelope: origin.url)
    dest = tmp_path / "checkout"
    with pytest.raises(pc.PrecheckRefusal):
        get(fake, verified_for(fake, origin), dest)
    assert not dest.exists()


def test_the_public_api_has_no_file_transport_or_url_override() -> None:
    params = set(inspect.signature(pc.acquire).parameters)
    assert params == {"authority", "config", "dest", "operations", "now", "signature_verifier"}
    assert pc._PROTOCOLS == "https"


@pytest.mark.parametrize("name", ["exists", "relative", "no-parent"])
def test_the_destination_must_be_a_fresh_absolute_path(fake: Fake, seam: Origin, tmp_path: Path, name: str) -> None:
    dest = {"exists": tmp_path, "relative": Path("rel-dest"), "no-parent": tmp_path / "x" / "y"}[name]
    marker = tmp_path / "keep.txt"
    marker.write_text("mine")
    with pytest.raises(pc.PrecheckRefusal) as err:
        get(fake, verified_for(fake, seam), dest)
    assert err.value.reason == pc.R_ACQUIRE
    assert marker.read_text() == "mine"


def test_a_requested_filter_and_a_submodule_in_the_fetched_repository_do_nothing(
    fake: Fake, seam: Origin, tmp_path: Path
) -> None:
    dest = tmp_path / "checkout"
    get(fake, verified_for(fake, seam), dest)
    assert not (dest / "x").exists()
    assert "filter" not in (dest / ".git" / "config").read_text().replace("filter.lfs", "")


# ------------------------------------------------------------------------------------------ authority


def test_verified_cannot_be_built_copied_or_pickled(fake: Fake) -> None:
    verified = check(fake)
    with pytest.raises(TypeError):
        pc.Verified(object(), verified.envelope)
    with pytest.raises(TypeError):
        pc.Verified(cast(Any, None), verified.envelope)
    for attempt in (copy.copy, copy.deepcopy, pickle.dumps):
        with pytest.raises(TypeError):
            attempt(verified)


def test_acquire_refuses_anything_that_is_not_a_verified_or_an_envelope(fake: Fake, tmp_path: Path) -> None:
    envelope_dict = json.loads(run(fake).to_json())
    for bad in (envelope_dict, run(fake).to_json(), None):
        with pytest.raises(pc.PrecheckRefusal) as err:
            get(fake, bad, tmp_path / "c")
        assert err.value.reason == pc.R_AUTH
    assert not (tmp_path / "c").exists()


class Accepts:
    def __init__(self, ok: bool) -> None:
        self.ok = ok
        self.payloads: list[bytes] = []

    def verify(self, payload: bytes, signature: str) -> bool:
        self.payloads.append(payload)
        return self.ok and signature == "sig-ok"


def signed(fake: Fake, origin: Origin, signature: str | None = "sig-ok") -> pc.Envelope:
    return replace(verified_for(fake, origin).envelope, signature=signature).sealed()


def test_an_envelope_from_disk_is_refused_without_a_signature_verifier(
    fake: Fake, seam: Origin, tmp_path: Path
) -> None:
    on_disk = pc.envelope_from_json(signed(fake, seam).to_json())
    with pytest.raises(pc.PrecheckRefusal) as err:
        get(fake, on_disk, tmp_path / "c")
    assert err.value.reason == pc.R_UNSIGNED
    assert not (tmp_path / "c").exists()


def test_a_forged_envelope_with_a_recomputed_digest_does_not_authorize_a_fetch(
    fake: Fake, seam: Origin, tmp_path: Path
) -> None:
    forged = replace(run(fake), commit=seam.first, tree=seam.tree(seam.first)).sealed()
    assert forged.content_sha256 == forged.digest()
    with pytest.raises(pc.PrecheckRefusal) as err:
        get(fake, forged, tmp_path / "c")
    assert err.value.reason == pc.R_UNSIGNED


def test_a_verifier_that_rejects_or_a_missing_signature_is_refused(fake: Fake, seam: Origin, tmp_path: Path) -> None:
    for envelope, ok in (
        (signed(fake, seam), False),
        (signed(fake, seam, signature=None), True),
        (signed(fake, seam, ""), True),
    ):
        with pytest.raises(pc.PrecheckRefusal) as err:
            get(fake, envelope, tmp_path / "c", signature_verifier=Accepts(ok))
        assert err.value.reason == pc.R_BAD_SIGNATURE
    assert not (tmp_path / "c").exists()


def test_a_signature_the_verifier_accepts_is_enough_and_covers_the_body(
    fake: Fake, seam: Origin, tmp_path: Path
) -> None:
    verifier = Accepts(True)
    envelope = signed(fake, seam)
    done = get(fake, envelope, tmp_path / "c", signature_verifier=verifier)
    assert done.commit == seam.first
    assert verifier.payloads == [envelope.signing_payload()]
    assert b"sig-ok" not in envelope.signing_payload() and seam.first.encode() in envelope.signing_payload()


def test_an_accepted_signature_does_not_excuse_a_broken_digest_or_an_expired_envelope(
    fake: Fake, seam: Origin, tmp_path: Path
) -> None:
    envelope = signed(fake, seam)
    with pytest.raises(pc.PrecheckRefusal) as err:
        get(fake, replace(envelope, tree="f" * 40), tmp_path / "c", signature_verifier=Accepts(True))
    assert err.value.reason == pc.R_DIGEST
    with pytest.raises(pc.PrecheckRefusal) as err:
        get(fake, envelope, tmp_path / "c", signature_verifier=Accepts(True), now=NOW + timedelta(hours=2))
    assert err.value.reason == pc.R_EXPIRED


# ------------------------------------------------------------------------------------------ git binary and bounds


def script(folder: Path, body: str, mode: int = 0o700) -> Path:
    path = folder / "fakegit"
    path.write_text(f"#!{sys.executable}\nimport os, sys, time, subprocess\n" + textwrap.dedent(body))
    path.chmod(mode)
    return path


def test_the_git_binary_must_be_configured_absolute_regular_executable_and_not_world_writable(
    fake: Fake, tmp_path: Path
) -> None:
    good = script(tmp_path, "sys.exit(0)\n")
    assert pc.check_git(str(good)) == str(good)
    world = script(tmp_path, "sys.exit(0)\n", 0o777)
    plain = tmp_path / "plain"
    plain.write_text("x")
    plain.chmod(0o600)
    for bad in ("", "git", "./fakegit", str(tmp_path / "missing"), str(tmp_path), str(world), str(plain)):
        with pytest.raises(pc.PrecheckRefusal) as err:
            pc.check_git(bad)
        assert err.value.reason == pc.R_GIT


def test_acquire_checks_git_first_and_never_looks_on_path(
    fake: Fake, seam: Origin, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    verified = verified_for(fake, seam)
    monkeypatch.setenv("PATH", str(Path(GIT).parent))
    for config in (cfg(fake), cfg(fake, git_path="git")):
        with pytest.raises(pc.PrecheckRefusal) as err:
            get(fake, verified, tmp_path / "c", config)
        assert err.value.reason == pc.R_GIT
    assert not (tmp_path / "c").exists()


def test_git_runs_with_a_path_of_only_its_own_folder(fake: Fake, seam: Origin, tmp_path: Path) -> None:
    folder = tmp_path / "g"
    folder.mkdir()
    log = folder / "env.json"
    git = script(
        folder,
        f"json.dump(dict(os.environ), open({str(log)!r}, 'w'))\nsys.exit(1)\n".replace(
            "json.dump", "__import__('json').dump"
        ),
    )
    with pytest.raises(pc.PrecheckRefusal):
        get(fake, verified_for(fake, seam), tmp_path / "c", acq_cfg(fake, git_path=str(git)))
    env = json.loads(log.read_text())
    assert env["PATH"] == str(folder) and "HOME" in env and env["HOME"] == "/nonexistent"
    assert env["GIT_ALLOW_PROTOCOL"] == "https:file"  # the seam in this test; production is https


def gone(pid: int) -> bool:
    for _ in range(60):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.1)
    return False


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_endless_git_output_is_cut_off_and_the_process_is_gone(
    fake: Fake, seam: Origin, tmp_path: Path, stream: str
) -> None:
    folder = tmp_path / "g"
    folder.mkdir()
    pidfile = folder / "pid"
    git = script(
        folder,
        f"open({str(pidfile)!r}, 'w').write(str(os.getpid()))\n"
        f"while True:\n    sys.{stream}.write('x' * 65536)\n    sys.{stream}.flush()\n",
    )
    started = time.monotonic()
    with pytest.raises(pc.PrecheckRefusal) as err:
        get(fake, verified_for(fake, seam), tmp_path / "c", acq_cfg(fake, git_path=str(git), git_timeout_seconds=60))
    assert err.value.reason == pc.R_OVERSIZE
    assert time.monotonic() - started < 30
    assert gone(int(pidfile.read_text()))
    assert not (tmp_path / "c").exists()


def test_a_hung_git_is_killed_at_the_deadline(fake: Fake, seam: Origin, tmp_path: Path) -> None:
    folder = tmp_path / "g"
    folder.mkdir()
    pidfile = folder / "pid"
    git = script(folder, f"open({str(pidfile)!r}, 'w').write(str(os.getpid()))\ntime.sleep(300)\n")
    with pytest.raises(pc.PrecheckRefusal) as err:
        get(fake, verified_for(fake, seam), tmp_path / "c", acq_cfg(fake, git_path=str(git), git_timeout_seconds=1))
    assert err.value.reason == pc.R_TIMEOUT
    assert gone(int(pidfile.read_text()))


def test_a_descendant_that_outlives_git_is_killed_with_its_group(fake: Fake, seam: Origin, tmp_path: Path) -> None:
    folder = tmp_path / "g"
    folder.mkdir()
    pidfile = folder / "child"
    git = script(
        folder,
        "child = subprocess.Popen(['/bin/sleep', '300'])\n"
        f"open({str(pidfile)!r}, 'w').write(str(child.pid))\nsys.exit(0)\n",
    )
    with pytest.raises(pc.PrecheckRefusal):
        get(fake, verified_for(fake, seam), tmp_path / "c", acq_cfg(fake, git_path=str(git)))
    assert gone(int(pidfile.read_text()))


# ------------------------------------------------------------------------------------------ hand-built signed envelopes


def hand(fake: Fake, origin: Origin, **over: Any) -> pc.Envelope:
    """An envelope built by hand: valid digest, signature the stub accepts, everything else as the test says."""
    return replace(signed(fake, origin), **over).sealed()


def hand_warn(fake: Fake, origin: Origin, **over: Any) -> pc.Envelope:
    base = signed(fake, origin)
    counts = {**base.counts, "medium": 1}
    fields = {"verdict": "warn", "counts": counts, "exception_id": "EXC-1", "exception_expires_at": base.expires_at}
    return replace(base, **{**fields, **over}).sealed()


def refused_signed(envelope: pc.Envelope, fake: Fake, tmp_path: Path, reason: str) -> None:
    verifier = Accepts(True)
    with pytest.raises(pc.PrecheckRefusal) as err:
        get(fake, envelope, tmp_path / "c", signature_verifier=verifier)
    assert err.value.reason == reason
    assert envelope.content_sha256 == envelope.digest()  # the digest was fine: only the invariants refused it
    assert not (tmp_path / "c").exists()


def test_the_hand_built_baseline_is_accepted(fake: Fake, seam: Origin, tmp_path: Path) -> None:
    assert get(fake, hand(fake, seam), tmp_path / "a", signature_verifier=Accepts(True)).commit == seam.first
    ok = hand_warn(fake, seam)
    assert get(fake, ok, tmp_path / "b", signature_verifier=Accepts(True)).commit == seam.first


def zero(**over: int) -> dict[str, int]:
    return {**{k: 0 for k in pc.SEVERITIES}, **over}


@pytest.mark.parametrize(
    ("over", "reason"),
    [
        ({"requested_ref": "a" * 40}, pc.R_COMMIT_MISMATCH),
        ({"requested_ref": "--upload-pack=x"}, pc.R_REF),
        ({"counts": zero(critical=1)}, pc.R_FAILED),
        ({"counts": zero(high=1)}, pc.R_FAILED),
        ({"counts": zero(unknown=1)}, pc.R_FAILED),
        ({"counts": zero(medium=1)}, pc.R_COUNTS),
        ({"counts": {"low": 1}}, pc.R_COUNTS),
        ({"counts": zero(low=-1)}, pc.R_COUNTS),
        ({"verdict": "fail"}, pc.R_ENVELOPE),
        ({"verdict": "warn"}, pc.R_COUNTS),
        ({"exception_id": "EXC-1"}, pc.R_ENVELOPE),
        ({"exception_expires_at": "2026-11-29T12:30:00Z"}, pc.R_ENVELOPE),
        ({"allowed_operations": ("run",)}, pc.R_OPS),
        ({"allowed_operations": ("read", "clone")}, pc.R_OPS),
        ({"allowed_operations": ("clone", "clone")}, pc.R_OPS),
        ({"allowed_operations": ()}, pc.R_OPS),
        ({"allowed_operations": ("bogus",)}, pc.R_OPS),
        ({"allowed_operations": "clone"}, pc.R_ENVELOPE),
        ({"allowed_operations": ["clone"]}, pc.R_ENVELOPE),
        ({"commit": 7}, pc.R_COMMIT),
        ({"commit": "A" * 40}, pc.R_COMMIT),
        ({"tree": None}, pc.R_TREE),
        ({"tree": "z" * 40}, pc.R_TREE),
        ({"scanner_version": "x"}, pc.R_VERSION),
        ({"scanner_version": 3}, pc.R_VERSION),
        ({"finding_ids": ("bad id",)}, pc.R_FINDINGS),
        ({"finding_ids": "A-1"}, pc.R_ENVELOPE),
        ({"finding_ids": ()}, pc.R_FINDINGS),  # the counts declare a finding with no id
        ({"counts": zero(low=2), "finding_ids": ("F-1", "F-1")}, pc.R_FINDINGS),
        ({"finding_ids": ("F-1", "F-2")}, pc.R_FINDINGS),  # more ids than findings
        ({"counts": zero(), "finding_ids": ("F-1",)}, pc.R_FINDINGS),  # an id with no finding
        ({"schema": True}, pc.R_ENVELOPE),
        ({"schema": 2}, pc.R_SCHEMA),
        ({"created_at": 5}, pc.R_ENVELOPE),
        ({"expires_at": "2026-11-30T12:00:01Z"}, pc.R_ENVELOPE),
        ({"expires_at": "2026-11-29T11:59:59Z"}, pc.R_ENVELOPE),
        ({"policy_version": "bad policy"}, pc.R_ENVELOPE),
        ({"source_url": "https://evil.example.com/example/widget"}, pc.R_URL),
    ],
)
def test_a_signed_envelope_must_pass_the_same_invariants_as_a_checker_result(
    fake: Fake, seam: Origin, tmp_path: Path, over: dict[str, Any], reason: str
) -> None:
    refused_signed(hand(fake, seam, **over), fake, tmp_path, reason)


@pytest.mark.parametrize(
    ("over", "reason"),
    [
        ({"counts": zero(medium=1, critical=1)}, pc.R_FAILED),
        ({"counts": zero()}, pc.R_COUNTS),
        ({"exception_id": None}, pc.R_WARN),
        ({"exception_expires_at": None}, pc.R_WARN),
        ({"exception_id": "bad id"}, pc.R_EXCEPTION),
        ({"exception_expires_at": "2026-11-29T12:30:00Z"}, pc.R_ENVELOPE),
        ({"exception_expires_at": "nope"}, pc.R_ENVELOPE),
    ],
)
def test_a_signed_warn_envelope_must_have_a_consistent_exception(
    fake: Fake, seam: Origin, tmp_path: Path, over: dict[str, Any], reason: str
) -> None:
    refused_signed(hand_warn(fake, seam, **over), fake, tmp_path, reason)


@pytest.mark.parametrize("field", ["commit", "signature", "exception_expires_at", "content_sha256", "counts"])
def test_an_envelope_file_with_a_missing_or_extra_field_is_refused_even_if_signed(
    fake: Fake, seam: Origin, field: str
) -> None:
    body = json.loads(signed(fake, seam).to_json())
    del body[field]
    with pytest.raises(pc.PrecheckRefusal) as err:
        pc.envelope_from_json(json.dumps(body))
    assert err.value.reason == pc.R_ENVELOPE
    body = json.loads(signed(fake, seam).to_json())
    body["extra"] = "x"
    with pytest.raises(pc.PrecheckRefusal) as err:
        pc.envelope_from_json(json.dumps(body))
    assert err.value.reason == pc.R_ENVELOPE


def test_run_check_and_verify_apply_one_validator(fake: Fake, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    real = pc.check_attestation

    def spy(envelope: pc.Envelope, config: pc.PrecheckConfig) -> None:
        calls.append(envelope.verdict)
        real(envelope, config)

    monkeypatch.setattr(pc, "check_attestation", spy)
    pc.verify(check(fake).envelope, cfg(fake), ("clone",), now=NOW)
    assert calls == ["pass", "pass"]


def test_one_id_may_name_many_findings(fake: Fake, seam: Origin, tmp_path: Path) -> None:
    """The checker repeats an id per file, so three findings can carry two ids; that must stay acceptable."""
    envelope = hand(fake, seam, counts=zero(low=3), finding_ids=("F-1", "F-2"))
    assert get(fake, envelope, tmp_path / "c", signature_verifier=Accepts(True)).commit == seam.first
    fake.say(doc(counts=zero(low=3), findings=[{"id": i, "severity": "low"} for i in ("F-1", "F-1", "F-2")]), 0)
    assert run(fake).finding_ids == ("F-1", "F-2")


def test_without_a_digest_pin_the_envelope_records_only_the_scanner_version(fake: Fake, tmp_path: Path) -> None:
    """By default, different executables can report the same scanner version."""
    first = run(fake)
    assert not {"scanner_sha256", "scanner_path", "scanner_digest", "image_id"} & set(pc.Envelope.__dataclass_fields__)
    other = tmp_path / "other"
    other.mkdir()
    twin = Fake(other)
    twin.script.write_bytes(twin.script.read_bytes() + b"# different executable\n")
    assert run(twin, config=cfg(twin)).scanner_version == first.scanner_version
    assert "scanner_version" in pc.Envelope.__dataclass_fields__


def test_matching_scanner_sha256_allows_execution(fake: Fake) -> None:
    digest = hashlib.sha256(fake.script.read_bytes()).hexdigest()
    assert run(fake, config=cfg(fake, scanner_sha256=digest)).verdict == "pass"
    assert fake.was_run()


@pytest.mark.parametrize("case", ["match", "oversize", "timeout", "modified"])
def test_scanner_digest_limits(case: str, monkeypatch: pytest.MonkeyPatch) -> None:
    data = b"x" * 65537
    digest = hashlib.sha256(data).hexdigest()
    with tempfile.TemporaryFile() as scanner:
        scanner.write(data)
        scanner.seek(0)
        fd = scanner.fileno()
        opened = os.fstat(fd)
        if case == "match":
            monkeypatch.setattr(pc, "MAX_SCANNER_BINARY_BYTES", len(data))
            pc._verify_scanner_digest(fd, opened, digest)
            return
        if case == "oversize":
            monkeypatch.setattr(pc, "MAX_SCANNER_BINARY_BYTES", len(data) - 1)
        elif case == "timeout":
            ticks = iter([0.0, 0.1, pc.SCANNER_HASH_TIMEOUT_SECONDS + 1])
            monkeypatch.setattr("safo.precheck.time.monotonic", lambda: next(ticks))
        else:
            os.utime(fd, ns=(opened.st_atime_ns, opened.st_mtime_ns - 1_000_000_000))
        with pytest.raises(pc.PrecheckRefusal, match="digest") as err:
            pc._verify_scanner_digest(fd, opened, digest)
        assert err.value.reason == pc.R_START
        if case == "oversize":
            assert scanner.tell() == 0


def test_oversized_pinned_scanner_is_refused(fake: Fake, monkeypatch: pytest.MonkeyPatch) -> None:
    data = fake.script.read_bytes()
    monkeypatch.setattr(pc, "MAX_SCANNER_BINARY_BYTES", len(data) - 1)
    with pytest.raises(pc.PrecheckRefusal, match="digest") as err:
        run(fake, config=cfg(fake, scanner_sha256=hashlib.sha256(data).hexdigest()))
    assert err.value.reason == pc.R_START
    assert not fake.was_run()


def test_changed_scanner_is_refused_before_execution(fake: Fake) -> None:
    config = cfg(fake, scanner_sha256=hashlib.sha256(fake.script.read_bytes()).hexdigest())
    fake.script.write_bytes(fake.script.read_bytes() + b"# changed\n")
    with pytest.raises(pc.PrecheckRefusal, match="digest") as err:
        run(fake, config=config)
    assert err.value.reason == pc.R_START
    assert not fake.was_run()


@pytest.mark.parametrize("value", ["g" * 64, "A" * 64, "a" * 63, "a" * 65, 42])
def test_scanner_sha256_requires_64_lowercase_hex_digits(value: Any) -> None:
    with pytest.raises(ConfigError, match=r"precheck\.scanner_sha256"):
        pc.PrecheckConfig.from_mapping({"scanner_sha256": value})


def test_v111_clean_pass_and_unverified_builds(fake: Fake) -> None:
    clean = doc(sandbox_only=False, scanner_version="1.1.2")
    fake.say(clean, 0)
    assert run(fake).scanner_version == "1.1.2"
    for reason in ("BUILD-UNVERIFIED-CARGO", "BUILD-UNVERIFIED-ANT", "SCAN-INCOMPLETE", "SANDBOX-ERROR"):
        fake.say({**clean, "reason_codes": [reason]}, 0)
        refused(pc.R_UNVERIFIED_BUILD, fake)


def test_runtime_config_defaults_to_podman_and_validates(fake: Fake) -> None:
    assert pc.PrecheckConfig().runtime == "podman"
    fake.say(doc(), 0)
    run(fake, config=cfg(fake, runtime="auto"))
    assert fake.calls()["argv"] == ["scan", URL, "--ref", "main", "--json"]
    with pytest.raises(ConfigError, match=r"precheck\.runtime"):
        pc.PrecheckConfig.from_mapping({"runtime": "kvm"})


@pytest.mark.parametrize("value", [True, None, 0, "false"])
def test_v111_sandbox_only_refused(fake: Fake, value: Any) -> None:
    fake.say(doc(sandbox_only=value), 0)
    refused(pc.R_INCOMPLETE, fake)


def test_v111_version_pin_and_early_exits(fake: Fake) -> None:
    fake.say(doc(scanner_version="1.1.0"), 0)
    refused(pc.R_VERSION, fake)
    fake.say(doc(scanner_version="1.1.0"), 0)
    assert run(fake, config=cfg(fake, scanner_pin="1.1.0")).scanner_version == "1.1.0"
    rust = doc(outcome="incomplete", verdict="incomplete", sandbox_only=True, reason_codes=["BUILD-UNVERIFIED-CARGO"])
    fake.say(rust, 2)
    refused(pc.R_UNVERIFIED_BUILD, fake)
    error = {
        key: rust[key]
        for key in (
            "schema",
            "outcome",
            "verdict",
            "sandbox_only",
            "reason_codes",
            "target",
            "commit",
            "tree",
            "scanner_version",
        )
    }
    error.update(outcome="error", sandbox_only=False, reason_codes=["SANDBOX-ERROR"], stage="sandbox", error="failed")
    fake.say(error, 2)
    refused(pc.R_UNVERIFIED_BUILD, fake)


def test_exit_two_malformed_utf8_is_not_json(fake: Fake, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pc, "_run_bounded", lambda *args: (2, b"\xff"))
    refused(pc.R_NOT_JSON, fake)


@pytest.mark.parametrize("code", [0, 2])
def test_scanner_chatter_before_result(fake: Fake, code: int) -> None:
    result = doc(reason_codes=["BUILD-UNVERIFIED-CARGO"] if code == 2 else [])
    fake.say("diagnostic chatter\n" + json.dumps(result) + "\n", code)
    if code == 2:
        refused(pc.R_UNVERIFIED_BUILD, fake)
    else:
        assert run(fake).verdict == "pass"


@pytest.mark.parametrize("code", [0, 2])
def test_scanner_chatter_after_result_is_not_json(fake: Fake, code: int) -> None:
    fake.say(json.dumps(doc()) + "\ndiagnostic chatter\n", code)
    refused(pc.R_NOT_JSON, fake)


@pytest.mark.parametrize(
    "reasons",
    [
        ["DOTNET-BUILD-UNVERIFIED"],
        ["BUILD-UNVERIFIED-CARGO"],
        ["OTHER", "DOTNET-BUILD-UNVERIFIED", "BUILD-UNVERIFIED-CARGO"],
    ],
)
def test_exit_two_unverified_build_reason_codes(fake: Fake, reasons: list[str]) -> None:
    fake.say(doc(reason_codes=reasons), 2)
    refused(pc.R_UNVERIFIED_BUILD, fake)


def test_precheck_changelog_fragments_preserve_entries() -> None:
    root = Path(__file__).resolve().parents[1]
    assert (root / "changelog.d/994.changed.md").read_text(encoding="utf-8") == (
        "Parse early scanner exits consistently and recognize all unverified build reasons (#736). "
        "Precheck accepts the approved scanner envelope and refuses unverified builds and version drift.\n"
    )


@pytest.mark.parametrize("enabled", [False, True])
def test_snyk_opt_in(fake: Fake, enabled: bool) -> None:
    config = cfg(fake, checker_env_passthrough=("SNYK_TOKEN",))
    if enabled:
        config = replace(config, snyk=True)
    run(fake, config=config, environ={"SNYK_TOKEN": "fixture"})
    call = fake.calls()
    assert call["argv"].count("--snyk") == int(enabled)
    assert call["env"].get("SNYK_TOKEN") == ("fixture" if enabled else None)
    assert pc.scanner_env(pc.PrecheckConfig(snyk=enabled), "/", {"SNYK_TOKEN": "fixture"}).get("SNYK_TOKEN") == (
        "fixture" if enabled else None
    )


def test_default_scanner_ignores_caller_path(fake: Fake, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATH", str(fake.folder))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    folder = Path.home() / ".local/bin"
    folder.mkdir(parents=True, exist_ok=True)
    os.chmod(Path.home() / ".local", 0o700)
    os.chmod(folder, 0o700)
    trusted = Fake(folder)
    run(fake, config=cfg(fake, bouncer_command=("bouncer",), checker_env_passthrough=("PATH",)))
    assert not fake.was_run()
    assert trusted.calls()["env"]["PATH"] == "/usr/local/bin:/usr/bin:/bin"


def test_scanner_under_tmp_is_refused() -> None:
    with tempfile.TemporaryDirectory(dir="/tmp") as name:
        scanner = Fake(Path(name))
        refused(pc.R_START, scanner)
        assert not scanner.was_run()


@pytest.mark.parametrize("bit", [stat.S_ISUID, stat.S_ISGID], ids=["setuid", "setgid"])
def test_privileged_executable_is_refused(fake: Fake, monkeypatch: pytest.MonkeyPatch, bit: int) -> None:
    original = Path.lstat

    def privileged(path: Path) -> os.stat_result:
        info = original(path)
        if path != fake.script:
            return info
        fields = list(info)
        fields[stat.ST_MODE] = info.st_mode | bit
        return os.stat_result(fields)

    monkeypatch.setattr(Path, "lstat", privileged)
    refused(pc.R_START, fake)
    assert not fake.was_run()
    with pytest.raises(pc.PrecheckRefusal) as err:
        pc.check_git(str(fake.script))
    assert err.value.reason == pc.R_GIT


def test_binary_trust(fake: Fake) -> None:
    link = fake.folder / "link"
    link.symlink_to(fake.script)
    for path in (str(link), "./bouncer"):
        refused(pc.R_START, fake, config=cfg(fake, bouncer_command=(path,)))
        with pytest.raises(pc.PrecheckRefusal, match=pc.R_GIT):
            pc.check_git(path)
    assert not fake.was_run()


@pytest.mark.parametrize(
    ("binary_mode", "directory_mode", "private", "allowed"),
    [
        (0o720, 0o700, True, False),
        (0o702, 0o700, True, False),
        (0o700, 0o775, True, True),
        (0o700, 0o775, False, False),
        (0o700, 0o777, True, False),
    ],
)
def test_binary_permissions(
    fake: Fake, monkeypatch: pytest.MonkeyPatch, binary_mode: int, directory_mode: int, private: bool, allowed: bool
) -> None:
    fake.script.chmod(binary_mode)
    fake.folder.chmod(directory_mode)
    gid = fake.folder.stat().st_gid
    monkeypatch.setattr(os, "getegid", lambda: gid)
    monkeypatch.setattr(trust, "private_group", lambda group: group == gid and private)
    if allowed:
        assert pc.check_git(str(fake.script)) == str(fake.script)
        assert run(fake).verdict == "pass"
    else:
        refused(pc.R_START, fake)
        with pytest.raises(pc.PrecheckRefusal, match=pc.R_GIT):
            pc.check_git(str(fake.script))
        assert not fake.was_run()


@pytest.mark.parametrize(
    ("mode", "private", "allowed"), [(0o775, True, True), (0o775, False, False), (0o777, True, False)]
)
def test_destination_ancestor_permissions(
    fake: Fake, seam: Origin, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: int, private: bool, allowed: bool
) -> None:
    authority = verified_for(fake, seam)
    ancestor = tmp_path / "ancestor"
    parent = ancestor / "parent"
    parent.mkdir(parents=True, mode=0o700)
    ancestor.chmod(mode)
    monkeypatch.setattr(trust, "private_group", lambda gid: private)
    dest = parent / "checkout"
    if allowed:
        assert get(fake, authority, dest).path == dest
    else:
        with pytest.raises(pc.PrecheckRefusal) as err:
            get(fake, authority, dest)
        assert err.value.reason == pc.R_ACQUIRE
        assert not dest.exists()
