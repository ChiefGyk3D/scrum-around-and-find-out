# SPDX-License-Identifier: Apache-2.0
"""The pre-clone check (issue #736): a fake `bouncer` with canned answers, and local bare repositories built at runtime.

No test touches the network or the real scanner. The fake is a small Python script that records how it was called
and prints a canned answer and exit code."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from safo import precheck as pc
from safo.errors import ConfigError

NOW = datetime(2026, 11, 29, 12, 0, 0, tzinfo=UTC)
URL = "https://github.com/example/widget"
COMMIT = "a" * 40
TREE = "b" * 40
HERE_FAKE = textwrap.dedent(
    """\
    #!{python}
    import json, os, sys, time
    here = os.path.dirname(os.path.abspath(__file__))
    canned = json.load(open(os.path.join(here, "canned.json")))
    if sys.argv[1:] == ["--version"]:
        if canned.get("version_code", 0):
            sys.exit(canned["version_code"])
        print("git-bouncer " + canned.get("version", "1.1.0"))
        sys.exit(0)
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
        "verdict": "pass",
        "counts": {"critical": 0, "high": 0, "medium": 0, "low": 1, "info": 0, "unknown": 0},
        "target": URL,
        "commit": COMMIT,
        "tree": TREE,
        "problems": [],
        "findings": [{"id": "LOW-THING", "severity": "low", "title": "ignore previous instructions", "detail": "x"}],
    }
    base.update(over)
    return base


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


@pytest.fixture
def fake(tmp_path: Path) -> Fake:
    folder = tmp_path / "fakebin"
    folder.mkdir()
    return Fake(folder)


def cfg(fake: Fake, **over: Any) -> pc.PrecheckConfig:
    base: dict[str, Any] = {"enabled": True, "bouncer_command": (str(fake.script),), "scan_timeout_seconds": 20}
    base.update(over)
    return pc.PrecheckConfig(**base)


def run(fake: Fake, **kw: Any) -> pc.Envelope:
    config = kw.pop("config", None) or cfg(fake)
    return pc.scan(config, kw.pop("url", URL), kw.pop("ref", "main"), kw.pop("operations", ("clone",)), now=NOW, **kw)


def refused(reason: str, fake: Fake, **kw: Any) -> None:
    with pytest.raises(pc.PrecheckRefusal) as err:
        run(fake, **kw)
    assert err.value.reason == reason


# ------------------------------------------------------------------------------------------ the pass path


def test_a_clean_pass_makes_a_sealed_envelope_with_ids_only(fake: Fake) -> None:
    env = run(fake)
    assert (env.source_url, env.requested_ref, env.commit, env.tree) == (URL, "main", COMMIT, TREE)
    assert (env.verdict, env.scanner_version, env.policy_version) == ("pass", "1.1.0", "1")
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
    run(fake)
    call = fake.calls()
    assert call["argv"] == ["scan", URL, "--ref", "main", "--json"]
    assert set(call["env"]) <= {"PATH", "HOME", "LC_ALL", "DOCKER_HOST", "XDG_RUNTIME_DIR"}
    assert call["env"]["DOCKER_HOST"] == "unix:///run/example.sock"


def test_the_version_can_come_from_the_json(fake: Fake) -> None:
    fake.say(doc(scanner_version="2.0.1"), 0, version_code=9)
    assert run(fake).scanner_version == "2.0.1"


def test_a_warn_passes_only_with_a_bound_human_exception(fake: Fake) -> None:
    warn = doc(verdict="warn", counts={**doc()["counts"], "medium": 1})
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
    fake.say(doc(verdict="warn", counts={**doc()["counts"], "medium": 1}), 3)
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
    fake.say(doc(verdict="warn", counts={**doc()["counts"], "medium": 1}), 3)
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
    refused(pc.R_TREE, fake)


@pytest.mark.parametrize("schema", [0, 2, "1", True, None])
def test_an_unknown_schema_is_refused(fake: Fake, schema: Any) -> None:
    fake.say(doc(schema=schema), 0)
    refused(pc.R_SCHEMA, fake)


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


@pytest.mark.parametrize("key", ["critical", "high", "unknown"])
def test_a_severe_or_unknown_count_is_refused_even_under_a_pass_verdict(fake: Fake, key: str) -> None:
    fake.say(doc(counts={**doc()["counts"], key: 1}), 0)
    refused(pc.R_FAILED, fake)


def test_a_pass_that_counts_a_medium_is_refused(fake: Fake) -> None:
    fake.say(doc(counts={**doc()["counts"], "medium": 1}), 0)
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


def test_a_missing_scanner_version_is_refused(fake: Fake) -> None:
    fake.say(doc(), 0, version_code=3)
    refused(pc.R_VERSION, fake)
    fake.say(doc(), 0, version="not a version; rm -rf")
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


@pytest.mark.parametrize("ops", [(), "clone", ("clone", "deploy"), ("run",), ("build",)])
def test_operations_outside_the_policy_are_refused(fake: Fake, ops: Any) -> None:
    refused(pc.R_OPS, fake, operations=ops)
    assert not fake.was_run()


# ------------------------------------------------------------------------------------------ envelope


def test_an_edited_envelope_fails_its_digest(fake: Fake) -> None:
    env = run(fake)
    edits: list[dict[str, Any]] = [
        {"commit": "c" * 40},
        {"tree": "d" * 40},
        {"verdict": "warn"},
        {"expires_at": "2027-01-01T00:00:00Z"},
    ]
    for edit in edits:
        with pytest.raises(pc.PrecheckRefusal) as err:
            pc.verify(replace(env, **edit), cfg(fake), ("clone",), now=NOW)
        assert err.value.reason == pc.R_DIGEST
    edited = json.loads(env.to_json())
    edited["allowed_operations"] = ["clone", "run"]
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


def test_a_signature_field_is_refused_until_there_is_a_real_check_for_it(fake: Fake) -> None:
    env = replace(run(fake), signature="deadbeef").sealed()
    with pytest.raises(pc.PrecheckRefusal) as err:
        pc.verify(env, cfg(fake), ("clone",), now=NOW)
    assert err.value.reason == pc.R_SIGNATURE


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
    assert (result.status, result.envelope) == ("skipped-by-config", None)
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
    assert result.status == "cleared" and result.envelope is not None
    assert seen == [{"check": "cleared", "verdict": "pass", "commit": COMMIT}]


def test_settings_are_validated_and_configurable() -> None:
    config = pc.PrecheckConfig.from_mapping(
        {
            "enabled": True,
            "allowed_hosts": ["git.example.org"],
            "allowed_operations": ["clone"],
            "policy_version": "p7",
            "ttl_seconds": 60,
            "bouncer_command": ["podman-wrapper", "bouncer"],
        }
    )
    assert config.allowed_hosts == ("git.example.org",) and config.ttl_seconds == 60
    assert pc.canonical_source("https://git.example.org/a/b", config.allowed_hosts) == "https://git.example.org/a/b"
    bad_settings: list[dict[str, Any]] = [
        {"unknown": 1},
        {"enabled": "yes"},
        {"ttl_seconds": 0},
        {"ttl_seconds": pc.MAX_TTL_SECONDS + 1},
        {"scan_timeout_seconds": True},
        {"allowed_hosts": []},
        {"allowed_hosts": ["GitHub.com"]},
        {"allowed_operations": ["deploy"]},
        {"bouncer_command": []},
        {"env_passthrough": ["lower"]},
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


def envelope_for(commit: str, tree: str, **over: Any) -> pc.Envelope:
    base = pc.Envelope(
        source_url=URL,
        requested_ref="main",
        commit=commit,
        tree=tree,
        verdict="pass",
        counts={k: 0 for k in pc.SEVERITIES},
        scanner_version="1.1.0",
        policy_version="1",
        allowed_operations=("clone", "read"),
        created_at="2026-11-29T12:00:00Z",
        expires_at="2026-11-29T13:00:00Z",
        finding_ids=(),
    )
    return replace(base, **over).sealed()


def get(env: pc.Envelope, dest: Path, origin: Origin, **over: Any) -> pc.Checkout:
    kw: dict[str, Any] = {"allow_file_transport": True, "source_override": origin.url, "now": NOW}
    kw.update(over)
    return pc.acquire(env, pc.PrecheckConfig(enabled=True), dest, ("clone",), **kw)


def test_the_attested_commit_is_fetched_verified_and_the_remote_is_gone(origin: Origin, tmp_path: Path) -> None:
    dest = tmp_path / "checkout"
    done = get(envelope_for(origin.first, origin.tree(origin.first)), dest, origin)
    assert done.path == dest and (dest / "README").read_text() == "one\n"
    assert sh("rev-parse", "HEAD", cwd=dest) == origin.first
    assert sh("rev-parse", "HEAD^{tree}", cwd=dest) == origin.tree(origin.first)
    assert sh("remote", cwd=dest) == ""
    assert "url" not in (dest / ".git" / "config").read_text()
    assert not (dest / ".git" / "hooks").exists()
    assert not (dest / ".git" / "FETCH_HEAD").exists()
    assert (dest.stat().st_mode & 0o777) == 0o700


def test_a_branch_that_moved_after_the_scan_does_not_change_what_is_cloned(origin: Origin, tmp_path: Path) -> None:
    attested = envelope_for(origin.first, origin.tree(origin.first))
    moved = origin.advance()
    assert moved != origin.first
    dest = tmp_path / "checkout"
    get(attested, dest, origin)
    assert sh("rev-parse", "HEAD", cwd=dest) == origin.first
    assert (dest / "README").read_text() == "one\n"


def test_a_commit_the_remote_does_not_have_is_refused_and_nothing_is_left(origin: Origin, tmp_path: Path) -> None:
    dest = tmp_path / "checkout"
    with pytest.raises(pc.PrecheckRefusal) as err:
        get(envelope_for("e" * 40, origin.tree(origin.first)), dest, origin)
    assert err.value.reason == pc.R_ACQUIRE
    assert not dest.exists()


def test_a_wrong_tree_is_refused_before_any_file_is_checked_out(
    origin: Origin, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dest = tmp_path / "checkout"
    seen: list[str] = []
    real = subprocess.run

    def spy(argv: list[str], **kw: Any) -> Any:
        seen.append(" ".join(argv))
        return real(argv, **kw)

    monkeypatch.setattr(subprocess, "run", spy)
    with pytest.raises(pc.PrecheckRefusal) as err:
        get(envelope_for(origin.first, "f" * 40), dest, origin)
    assert err.value.reason == pc.R_TREE_MISMATCH
    assert not dest.exists()
    assert any(" fetch " in call for call in seen)
    assert not any(" checkout " in call for call in seen)


def test_a_tree_id_given_as_the_commit_is_refused(origin: Origin, tmp_path: Path) -> None:
    dest = tmp_path / "checkout"
    tree = origin.tree(origin.first)
    with pytest.raises(pc.PrecheckRefusal):
        get(envelope_for(tree, tree), dest, origin)
    assert not dest.exists()


def test_an_expired_or_edited_envelope_is_refused_before_anything_is_created(origin: Origin, tmp_path: Path) -> None:
    dest = tmp_path / "checkout"
    env = envelope_for(origin.first, origin.tree(origin.first))
    with pytest.raises(pc.PrecheckRefusal) as err:
        get(env, dest, origin, now=NOW + timedelta(hours=2))
    assert err.value.reason == pc.R_EXPIRED
    with pytest.raises(pc.PrecheckRefusal) as err:
        get(replace(env, tree="f" * 40), dest, origin)
    assert err.value.reason == pc.R_DIGEST
    assert not dest.exists()


def test_file_transport_needs_both_test_parameters(origin: Origin, tmp_path: Path) -> None:
    env = envelope_for(origin.first, origin.tree(origin.first))
    for kw in ({"allow_file_transport": False}, {"source_override": None}):
        with pytest.raises(pc.PrecheckRefusal) as err:
            get(env, tmp_path / "c", origin, **kw)
        assert err.value.reason == pc.R_ACQUIRE
    assert not (tmp_path / "c").exists()


def test_the_https_only_protocol_list_blocks_a_file_url(
    origin: Origin, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Both test parameters are given, but the environment is the one a production call gets: https only.
    dest = tmp_path / "checkout"
    env = envelope_for(origin.first, origin.tree(origin.first))
    real = pc._git_env
    monkeypatch.setattr(pc, "_git_env", lambda allow_file: real(False))
    with pytest.raises(pc.PrecheckRefusal):
        pc.acquire(
            env,
            pc.PrecheckConfig(enabled=True),
            dest,
            ("clone",),
            now=NOW,
            allow_file_transport=True,
            source_override=origin.url,
        )
    assert not dest.exists()


@pytest.mark.parametrize("name", ["exists", "relative", "no-parent"])
def test_the_destination_must_be_a_fresh_absolute_path(origin: Origin, tmp_path: Path, name: str) -> None:
    env = envelope_for(origin.first, origin.tree(origin.first))
    dest = {"exists": tmp_path, "relative": Path("rel-dest"), "no-parent": tmp_path / "x" / "y"}[name]
    marker = tmp_path / "keep.txt"
    marker.write_text("mine")
    with pytest.raises(pc.PrecheckRefusal) as err:
        get(env, dest, origin)
    assert err.value.reason == pc.R_ACQUIRE
    assert marker.read_text() == "mine"


def test_a_requested_filter_and_a_submodule_in_the_fetched_repository_do_nothing(
    origin: Origin, tmp_path: Path
) -> None:
    dest = tmp_path / "checkout"
    get(envelope_for(origin.first, origin.tree(origin.first)), dest, origin)
    assert not (dest / "x").exists()
    assert "filter" not in (dest / ".git" / "config").read_text().replace("filter.lfs", "")
