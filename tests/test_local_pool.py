# SPDX-License-Identifier: Apache-2.0
"""Local CLI through the transport boundary with a mixed pool and no live servers."""

from __future__ import annotations

import argparse
import datetime as dt
import json
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest

from agentsdata import A_MODELS, agents_dict
from localcli import cli, local_run
from safo import activity, agentsfile, headline, ollama
from safo.agentsfile import parse_agents
from safo.modes import local
from safo.statusgroups import Groups

MODEL = A_MODELS[1]


@pytest.fixture
def pool(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    data = agents_dict("http://127.0.0.1:10")
    endpoints = data["agents"]["ollama"]["endpoints"]
    base = "http://127.0.0.1:9"
    common = dict(roles=["general"], models=[MODEL], num_ctx_max=8192)
    endpoints[:] = [
        dict(common, id="native", url=base + "/native"),
        dict(common, id="direct", url=base + "/direct", backend="llama-cpp"),
        dict(common, id="swap", url=base + "/swap", backend="llama-swap", timeout_seconds=55),
        endpoints[0],
    ]
    doc = parse_agents(data)
    monkeypatch.setattr(agentsfile, "load_agents_merged", lambda *_: doc)
    monkeypatch.setattr(local, "load_agents_for", lambda *_: doc)
    monkeypatch.setattr(headline, "load_agents_for", lambda *_: doc)
    return tmp_path / "agents.yaml"


class Pool:
    def __init__(self) -> None:
        self.posts: list[tuple[str, bytes, float]] = []
        self.reported = MODEL
        self.window: int | None = 8192

    def request(self, url: str, *, data: bytes | None, timeout: float, **kwargs: Any) -> Any:
        if data is not None:
            self.posts.append((url, data, timeout))
            if url.endswith("/unload") or "/api/models/unload/" in url:
                return b"OK"
            if url.endswith("/api/generate"):
                return {"done": True}
            return {"choices": [{"message": {"content": "A steady week."}}], "model": self.reported}
        if url.endswith("/health"):
            return b"OK"
        if url.endswith("/direct/v1/models"):
            return {"data": [{"id": MODEL + ":latest"}]}
        if url.endswith("/swap/v1/models"):
            if self.window is None:
                return {"data": [{"id": MODEL}]}
            return {"data": [{"id": MODEL, "context_length": self.window}]}
        if url.endswith("/running"):
            return {"running": []}
        raise TimeoutError


@pytest.fixture
def transport(monkeypatch: pytest.MonkeyPatch) -> Pool:
    server = Pool()
    monkeypatch.setattr(ollama, "_request", server.request)
    return server


@pytest.mark.parametrize(("extra", "timeout"), [((), 55), (("--timeout", "12"), 12)])
def test_mixed_pool_skips_offline_and_wrong_model(
    pool: Path, transport: Pool, _private_home: Path, extra: tuple[str, ...], timeout: int
) -> None:
    prompt = pool.with_name("prompt")
    prompt.write_text("Check the log")
    log = pool.with_name("outcomes")
    code, out, err = local_run("ci-log-summary", prompt, pool, log, _private_home, *extra)
    assert code == 0, (out, err)
    [(url, data, seconds)] = transport.posts
    assert url.endswith("/swap/v1/chat/completions") and seconds == timeout
    assert "Check the log" in json.loads(data)["messages"][0]["content"]
    assert json.loads(log.read_text())["model"] == MODEL


def test_swap_rejects_alias_even_for_headlines(pool: Path, transport: Pool, _private_home: Path) -> None:
    transport.reported += ":latest"
    prompt = pool.with_name("prompt")
    prompt.write_text("Check the log")
    log = pool.with_name("outcomes")
    code, out, _ = local_run("ci-log-summary", prompt, pool, log, _private_home)
    assert code == 3 and "A steady week." not in out and not log.exists()
    groups = Groups(dt.date(2026, 10, 6), (), (), (), ())
    args = argparse.Namespace(agents=str(pool), agents_local="")
    assert headline.local_headline({"HOME": str(_private_home)}, args, groups) is None
    assert [seconds for _, _, seconds in transport.posts] == [55, 55]


def test_swap_live_context_guards_before_post(pool: Path, transport: Pool, _private_home: Path) -> None:
    transport.window = 1024
    prompt = pool.with_name("prompt")
    prompt.write_text("Check the log")
    code, _, _ = local_run("ci-log-summary", prompt, pool, pool.with_name("outcomes"), _private_home)
    assert code == 2 and not transport.posts


def test_explicit_unload_uses_only_named_endpoint(
    pool: Path, transport: Pool, _private_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(local, "time", Mock(monotonic=Mock(return_value=100.0)))
    args = ("local", "unload", "--agents", str(pool), "--endpoint")
    assert cli("--dry-run", *args, "swap", home=_private_home)[0] == 0 and not transport.posts
    assert cli(*args, "swap", home=_private_home)[0] == 0
    assert cli(*args, "native", "--model", MODEL, home=_private_home)[0] == 0
    assert cli(*args, "swap", "--model", MODEL, "--timeout", "3600", home=_private_home)[0] == 0
    [(swap, empty, seconds), (native, payload, default), (named, body, limit)] = transport.posts
    assert named.endswith("/swap/api/models/unload/" + MODEL) and body == b"" and limit == 3600
    assert swap.endswith("/swap/unload") and empty == b"" and seconds == 55
    assert native.endswith("/native/api/generate") and default == 120
    assert json.loads(payload) == {"model": MODEL, "keep_alive": 0, "stream": False}


@pytest.mark.parametrize(
    "extra",
    [
        (),
        ("--endpoint", "native"),
        ("--endpoint", "native", "--model", "other"),
        ("--endpoint", "instance-a", "--model", MODEL),
        ("--endpoint", "direct"),
        ("--endpoint", "swap", "--model", ""),
        ("--endpoint", "swap", "--model", "unknown"),
        ("--endpoint", "swap", "--timeout", "nan"),
    ],
)
def test_refuse_unsafe_unload(pool: Path, transport: Pool, _private_home: Path, extra: tuple[str, ...]) -> None:
    code, _, _ = cli("local", "unload", "--agents", str(pool), *extra, home=_private_home)
    assert code == 2 and not transport.posts


def test_local_help_describes_global_unload(_private_home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stop:
        cli("local", "--help", home=_private_home)
    assert stop.value.code == 0
    help_text = " ".join(capsys.readouterr().out.split())
    assert "all models on llama-swap" in help_text
    assert "required for Ollama unload" in help_text


def test_pinning_unavailable_model_prevents_failover(pool: Path, transport: Pool, _private_home: Path) -> None:
    prompt = pool.with_name("prompt")
    prompt.write_text("Check the log")
    code, out, _ = local_run(
        "ci-log-summary", prompt, pool, pool.with_name("outcomes"), _private_home, "--endpoint", "direct"
    )
    assert code == 1 and "not advertised" in out and not transport.posts


def test_activity_lists_only_native_ollama_unless_overridden(pool: Path) -> None:
    pool.touch()
    env = {"SAFO_AGENTS": str(pool)}
    base = agents_dict()["agents"]["ollama"]["endpoints"][0]["url"]
    assert activity._endpoint_urls(env, str(pool.parent)) == [base + "/native", "http://127.0.0.1:10"]
    env["LLM_LOCAL_URL"] = base + "/explicit/"
    assert activity._endpoint_urls(env, str(pool.parent)) == [base + "/explicit"]


def test_missing_context_skips_generation_even_with_requested_limit(
    pool: Path, transport: Pool, _private_home: Path
) -> None:
    transport.window = None
    prompt = pool.with_name("prompt")
    prompt.write_text("Check the log")
    log = pool.with_name("outcomes")
    code, out, _ = local_run("ci-log-summary", prompt, pool, log, _private_home, "--num-ctx", "4096")
    assert code == 1 and "context_length" in out and f"loaded_num_ctx[{MODEL}]" in out
    groups = Groups(dt.date(2026, 10, 6), (), (), (), ())
    assert (
        headline.local_headline(
            {"HOME": str(_private_home)}, argparse.Namespace(agents=str(pool), agents_local=""), groups
        )
        is None
    )
    assert not transport.posts and not log.exists()
