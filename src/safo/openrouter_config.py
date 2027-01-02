# SPDX-License-Identifier: Apache-2.0
"""Shared OpenRouter model, price and Doppler policy for preflight, chat and balance."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from safo import bounded

MILLION = 1_000_000
DEFAULT_MODEL = "openrouter/auto-code"
DEFAULT_PINNED = "qwen/qwen3-coder"
# MicroUSD per million tokens. Auto Code is a routing ceiling, not a fixed vendor price.
PRICE_FLOORS = {
    DEFAULT_MODEL: (5_000_000, 25_000_000),
    DEFAULT_PINNED: (300_000, 1_000_000),
    "qwen/qwen3-coder-next": (110_000, 800_000),
}
TIERS = ("auto-code", "pinned")
_FIELDS = {"model", "pinned_model", "prices", "doppler_project", "doppler_config", "doppler_secret"}
_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")
_SECRET = re.compile(r"[A-Z][A-Z0-9_]{0,127}")
_CACHE_PROVIDER = re.compile(r"openrouter-([ck])-([0-9a-f]{16})")


def cache_provider(source: str, selector_tag: str) -> str:
    """Keep source and selector in the provider name to preserve the shared cache schema."""
    if source not in ("credits", "key") or not re.fullmatch("[0-9a-f]{16}", selector_tag):
        raise ValueError("Invalid OpenRouter balance metadata")
    return f"openrouter-{source[0]}-{selector_tag}"


def parse_cache_provider(provider: str) -> tuple[str, str] | None:
    match = _CACHE_PROVIDER.fullmatch(provider)
    if match is None:
        return None
    return ("key" if match[1] == "k" else "credits"), match[2]


def validate_doppler(project: str, config: str, secret: str) -> None:
    for name, pattern in ((project, _NAME), (config, _NAME), (secret, _SECRET)):
        if not isinstance(name, str) or not pattern.fullmatch(name):
            raise ValueError("Invalid Doppler selector")


class UnverifiedPricing(ValueError):
    """Unsupported model or unsafe price ceiling."""


def _check_rates(model: str, input_rate: int, output_rate: int) -> None:
    if not isinstance(model, str) or model not in PRICE_FLOORS:
        raise UnverifiedPricing
    for rate, floor in zip((input_rate, output_rate), PRICE_FLOORS[model], strict=True):
        if type(rate) is not int or not floor <= rate <= 10**12:
            raise UnverifiedPricing


@dataclass(frozen=True)
class Config:
    model: str
    input_rate: int
    output_rate: int
    project: str
    config: str
    secret: str

    def __post_init__(self) -> None:
        _check_rates(self.model, self.input_rate, self.output_rate)
        validate_doppler(self.project, self.config, self.secret)

    @property
    def selector_tag(self) -> str:
        """Identify the Doppler names independently of pricing and key material."""
        names = "\0".join((self.project, self.config, self.secret))
        return hashlib.sha256(names.encode("ascii")).hexdigest()[:16]

    def cost(self, inputs: int, outputs: int) -> int:
        return (self.input_rate * inputs + self.output_rate * outputs + MILLION - 1) // MILLION


def parse_config(raw: bytes | None, model: str | None = None, tier: str | None = None) -> Config:
    if model is not None and tier is not None:
        raise ValueError("cannot specify both --model and --tier")
    if tier is not None and tier not in TIERS:
        raise ValueError("unknown tier")
    data = {} if raw is None else bounded.loads(raw, 65_536)
    if not isinstance(data, dict) or data.keys() - _FIELDS:
        raise ValueError("invalid openrouter.json")
    default = data.get("model", DEFAULT_MODEL)
    pinned = data.get("pinned_model", DEFAULT_PINNED)
    prices = data.get("prices", {})
    if not isinstance(prices, dict) or pinned == DEFAULT_MODEL:
        raise UnverifiedPricing
    rates = PRICE_FLOORS.copy()
    for name, entry in prices.items():
        if not isinstance(entry, dict) or set(entry) != {"input", "output"}:
            raise UnverifiedPricing
        _check_rates(name, entry["input"], entry["output"])
        rates[name] = entry["input"], entry["output"]
    selected = default if model is None else model
    if tier is not None:
        selected = pinned if tier == "pinned" else DEFAULT_MODEL
    if any(not isinstance(item, str) or item not in rates for item in (default, pinned, selected)):
        raise UnverifiedPricing
    return Config(
        selected,
        *rates[selected],
        data.get("doppler_project", "ai-keys"),
        data.get("doppler_config", "dev"),
        data.get("doppler_secret", "OPENROUTER_API_KEY"),
    )


def load_config(directory: Path, model: str | None = None, tier: str | None = None) -> Config:
    # Lazy import because preflight also imports the shared model table and parser.
    from safo.approvalbroker.lease_preflight import _read_strict_0600_file

    raw = _read_strict_0600_file(directory / "openrouter.json", 65_536)
    return parse_config(raw, model, tier)
