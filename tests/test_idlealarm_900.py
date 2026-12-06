import configparser
import io
import json
import os
from pathlib import Path

import pytest

from safo import idlealarm
from safo.ready import Item, Result


def result(*ids):
    return Result(tuple(Item(x, 1, "SECRET TITLE", "") for x in ids), 0, "")


def test_decisions_and_rearm(tmp_path, monkeypatch):
    transcript = tmp_path / "transcripts"
    transcript.mkdir()
    file = transcript / "session"
    file.write_text("x")
    os.utime(file, (100, 100))
    env = {"SAFO_IDLEALARM_TRANSCRIPTS": str(transcript), "SAFO_IDLEALARM_STATE_DIR": str(tmp_path / "state")}
    sent = []
    monkeypatch.setattr(idlealarm, "notify", lambda text, env: sent.append(text))
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result())
    assert idlealarm.check(env, 2000) == "no ready cards"
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result("a/b#1"))
    assert idlealarm.check(env, 200) == "transcript fresh"
    assert idlealarm.check(env, 2000) == "alarm"
    assert idlealarm.check(env, 2000) == "already alerted"
    os.utime(file, (101, 101))
    assert idlealarm.check(env, 2000) == "alarm"
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result("a/b#2"))
    assert idlealarm.check(env, 2000) == "alarm"
    assert len(sent) == 3 and all("SECRET TITLE" not in x for x in sent)
    assert idlealarm.check(env, 2000, dry=True) == "already alerted"
    assert len(sent) == 3


def test_failure_and_unsafe_state(tmp_path, monkeypatch):
    t = tmp_path / "t"
    t.mkdir()
    (t / "x").write_text("x")
    os.utime(t / "x", (1, 1))
    state = tmp_path / "s"
    state.mkdir()
    env = {"SAFO_IDLEALARM_TRANSCRIPTS": str(t), "SAFO_IDLEALARM_STATE_DIR": str(state)}
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: result("a/b#1"))
    monkeypatch.setattr(idlealarm, "notify", lambda *args: pytest.fail("notified"))
    p = state / "idlealarm.json"
    target = tmp_path / "target"
    target.write_text("{}")
    p.symlink_to(target)
    assert idlealarm.check(env, 2000) == "error"
    p.unlink()
    os.mkfifo(p)
    assert idlealarm.check(env, 2000) == "error"
    p.unlink()
    p.write_bytes(b"x" * 10000)
    assert idlealarm.check(env, 2000) == "error"
    p.write_text("{}")
    monkeypatch.setattr(idlealarm, "owned", lambda info: False)
    assert idlealarm.check(env, 2000) == "error"
    monkeypatch.setattr(idlealarm, "read_ready", lambda ctx: 1 / 0)
    assert idlealarm.check(env, 2000) == "error"


def test_units():
    root = Path(__file__).resolve().parents[1] / "packaging/systemd"
    service = configparser.ConfigParser(interpolation=None)
    service.read(root / "safo-idlealarm.service")
    for key in (
        "NoNewPrivileges",
        "PrivateTmp",
        "ProtectSystem",
        "ProtectHome",
        "ReadWritePaths",
        "MemoryMax",
        "CPUQuota",
        "TimeoutStartSec",
        "RestrictAddressFamilies",
    ):
        assert key in service["Service"]
    timer = configparser.ConfigParser()
    timer.read(root / "safo-idlealarm.timer")
    assert timer["Timer"]["OnUnitActiveSec"] == "5min"


def test_cli_dry_run(tmp_path, monkeypatch):
    from safo.cli import _run

    transcript = tmp_path / "transcripts"
    transcript.mkdir()
    (transcript / "session").write_text("x")
    os.utime(transcript / "session", (1, 1))
    source = tmp_path / "ready.json"
    source.write_text(json.dumps({"items": [{"id": "a/b#1", "number": 1, "title": "SECRET TITLE", "status": "Next"}]}))
    out = io.StringIO()
    monkeypatch.setattr(idlealarm, "notify", lambda *args: pytest.fail("sent"))
    rc = _run(
        ["idlealarm", "check", "--dry-run"],
        env={"HOME": str(tmp_path), "SAFO_READY_FILE": str(source), "SAFO_IDLEALARM_TRANSCRIPTS": str(transcript)},
        out=out,
    )
    assert rc == 0 and out.getvalue().strip() == "alarm"
