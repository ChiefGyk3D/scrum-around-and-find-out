# SPDX-License-Identifier: Apache-2.0
"""Local inference endpoint schema and setup examples."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from agentsdata import agents_dict
from safo.agentsfile import Endpoint, parse_agents
from safo.errors import ConfigError


def endpoint(**overrides: object) -> Endpoint:
    data = agents_dict()
    item = data["agents"]["ollama"]["endpoints"][0]
    item.update(protected_models=[], shared_with_production=False)
    item.pop("think", None)
    item.update(overrides)
    return parse_agents(data).agent("ollama").endpoints[0]


def test_defaults_keep_ollama_and_mixed_endpoints_independent() -> None:
    data = agents_dict()
    item = data["agents"]["ollama"]["endpoints"][0]
    item.update(
        backend="llama-cpp", chat_template_kwargs={"thinking": True}, reasoning_effort="low", timeout_seconds=3600
    )
    direct, original = parse_agents(data).agent("ollama").endpoints
    assert direct.backend == "llama-cpp"
    assert direct.chat_template_kwargs == (("thinking", True),)
    assert direct.reasoning_effort == "low"
    assert direct.timeout_seconds == 3600
    assert original.backend == "ollama"
    assert original.timeout_seconds == 0 and original.reasoning_effort == ""
    assert original.keep_alive == "30s"
    swap = endpoint(backend="llama-swap")
    assert swap.unload_path == "/unload"
    assert swap.chat_template_kwargs == (("enable_thinking", False),)
    custom = endpoint(backend="llama-swap", unload_path="/v2/stop_all-1", chat_template_kwargs={})
    assert custom.unload_path == "/v2/stop_all-1" and custom.chat_template_kwargs == ()


INVALID_OPTIONS: list[tuple[str, Any]] = [
    *(("backend", bad) for bad in [None, False, "openai", "LLAMA-CPP", "llama-swap "]),
    *(("timeout_seconds", bad) for bad in [None, True, 0, -5, 3601, 1.5, "60"]),
    *(("reasoning_effort", bad) for bad in [None, True, "", "auto", ["high"]]),
    ("chat_template_kwargs", None),
    ("chat_template_kwargs", []),
    ("chat_template_kwargs", {"enable_thinking": 1}),
    ("chat_template_kwargs", {"thinking": "true"}),
    ("chat_template_kwargs", {"model": True}),
    ("chat_template_kwargs", {1: True}),
    ("chat_template_kwargs", {"thinking": True, "enable_thinking": False}),
    ("shared_with_production", True),
    ("protected_models", ["resident-12b-thinking"]),
    ("keep_alive", "30s"),
    ("on_demand_models", ["small-4b-agent"]),
]


@pytest.mark.parametrize(("key", "value"), INVALID_OPTIONS)
def test_invalid_options_name_the_key(key: str, value: object) -> None:
    with pytest.raises(ConfigError, match=rf"endpoints\[0\]\.{key}"):
        endpoint(**{"backend": "llama-swap", key: value})


@pytest.mark.parametrize(
    "path",
    [
        None,
        1,
        "",
        "/",
        "unload",
        "//other",
        "http://other",
        "/a/../b",
        "/.",
        "/%2e%2e",
        "/a//b",
        "/a?b",
        "/a#b",
        "/a\\b",
        "/a\n",
        "/a\x00",
        "/a b",
        "/á",
        "/" + "a" * 256,
    ],
)
def test_unload_is_a_plain_path(path: object) -> None:
    with pytest.raises(ConfigError, match="unload_path"):
        endpoint(backend="llama-swap", unload_path=path)


@pytest.mark.parametrize("backend", ["ollama", "llama-cpp"])
def test_unload_override_only_applies_to_swap(backend: str) -> None:
    with pytest.raises(ConfigError, match="unload_path"):
        endpoint(backend=backend, unload_path="/unload")


@pytest.mark.parametrize("key", ["chat_template_kwargs", "reasoning_effort"])
def test_ollama_refuses_llama_template_options(key: str) -> None:
    with pytest.raises(ConfigError, match=key):
        endpoint(**{key: None})


def test_documented_endpoint_override_loads() -> None:
    text = (Path(__file__).parents[1] / "docs/local-llm.md").read_text()
    override = yaml.safe_load(text.replace("<loopback>", "127.0.0.1").split("```yaml\n", 1)[1].split("```", 1)[0])
    data = agents_dict()
    data["agents"]["ollama"].update(override["agents"]["ollama"])
    direct, swap = parse_agents(data).agent("ollama").endpoints
    assert (direct.backend, swap.backend) == ("llama-cpp", "llama-swap")


def test_think_defaults_to_template_and_can_be_overridden() -> None:
    with pytest.raises(ConfigError, match=r"profile\.thinking\.value"):
        endpoint(backend="llama-cpp", chat_template_kwargs={"thinking": True})
    assert not endpoint(backend="llama-cpp", chat_template_kwargs={"thinking": True}, think=False).think


@pytest.mark.parametrize("backend", ["llama-cpp", "llama-swap"])
def test_pin_cannot_exceed_cap(backend: str) -> None:
    with pytest.raises(ConfigError, match="loaded context exceeds num_ctx_max"):
        endpoint(backend=backend, loaded_num_ctx={"small-4b-agent": 8193}, num_ctx_max=8192)
