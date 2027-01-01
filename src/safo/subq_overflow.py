# SPDX-License-Identifier: Apache-2.0
"""One bounded, public-only, nonstreaming SubQ request. Every attempt spends a fresh broker debit."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from safo import agentsfile, bounded, dlp_policy, draftscan, kimi_budget, stdout_dlp, subq_transport, trust
from safo.approvalbroker.client import ApprovalBrokerClient
from safo.context import LocalContext
from safo.modes.budgets import account_home

SCOPE = "subq-api-overflow"
DLP_PROVIDER = "subq"
BUDGET_PREFIX = "subq"
MAX_PROMPT = 65536
MAX_ATTEMPTS = 3
MILLION = 1_000_000
# Uncached input, cached input, output. Reserve all input at the higher rate
# because cache hits are unknown before authorization.
VERIFIED_MODEL_PRICE_FLOORS_MICROUSD_PER_1M = {
    # Verified 2027-01-01 against api.subq.ai / console.subq.ai (pinned versioned models only)
    "subq-savant-1.5": (100_000, 10_000, 500_000),
    "subq-savant-1.4": (100_000, 10_000, 500_000),
}
TIER_MODELS = {
    "savant": "subq-savant-1.5",
    "legacy": "subq-savant-1.4",
}
EMAIL = re.compile(r"[\w.+%-]{1,128}@[\w.-]{1,253}\.\w+")
_INTERNAL_DOWNGRADE_RE = re.compile(r"(?im)^[ \t]*(?:data[-_ ]class|sensitivity|classification)[ \t]*:[ \t]*internal\b")


class UnverifiedPricing(ValueError):
    """The selected model has no verified floor or its configured rates are unsafe."""


@dataclass(frozen=True)
class Config:
    model: str
    base: str
    project: str
    input_rate: int
    output_rate: int

    def __post_init__(self) -> None:
        if not isinstance(self.model, str) or self.model not in VERIFIED_MODEL_PRICE_FLOORS_MICROUSD_PER_1M:
            raise UnverifiedPricing
        uncached, cached, output = VERIFIED_MODEL_PRICE_FLOORS_MICROUSD_PER_1M[self.model]
        if (
            type(self.input_rate) is not int
            or type(self.output_rate) is not int
            or not max(uncached, cached) <= self.input_rate <= 10**12
            or not output <= self.output_rate <= 10**12
        ):
            raise UnverifiedPricing

    def cost(self, inputs: int, outputs: int) -> int:
        return (self.input_rate * inputs + self.output_rate * outputs + MILLION - 1) // MILLION


def _config(directory: Path, model: str | None) -> Config:
    data = bounded.loads(trust.read_trusted_regular_file(directory / "subq.json", 65536))
    if not isinstance(data, dict) or data.keys() - {"model", "prices", "base", "allowed_bases", "doppler_project"}:
        raise ValueError
    selected = data["model"] if model is None else model
    if not isinstance(selected, str):
        raise UnverifiedPricing
    rates = data.get("prices")
    prices = rates.get(selected) if isinstance(rates, dict) else None
    if not isinstance(prices, dict) or set(prices) != {"input", "output"}:
        raise UnverifiedPricing
    base = data.get("base", subq_transport.DEFAULT_BASE)
    allowed = data.get("allowed_bases", [subq_transport.DEFAULT_BASE])
    if not isinstance(allowed, list) or not all(isinstance(item, str) for item in allowed):
        raise ValueError
    subq_transport.validate_base(base, tuple(allowed))
    project = data.get("doppler_project", "ai-keys")
    if not isinstance(project, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", project):
        raise ValueError
    return Config(selected, base, project, prices["input"], prices["output"])


def _check_class(
    directory: Path,
    issue: str,
    trusted: str | None,
    prompt: str,
    *,
    source_paths: tuple[str, ...] = (),
    repo_root: Path | None = None,
) -> None:
    base = directory / "agents.yaml"
    merged, raw = agentsfile.load_with_base(base, directory / "agents.local.yaml")
    # Validate the same base snapshot independently so an overlay cannot supply or repair a binding.
    original = agentsfile.parse_agents(raw, str(base), base_dir=directory)
    repo = issue.split("#")[0]
    effective = original.repo_setting(repo).data_class
    if trusted is not None:
        effective = dlp_policy.stricter_class(effective, trusted)
    if bool(source_paths) != (repo_root is not None):
        raise ValueError
    for config in (original, merged):
        setting = config.repo_setting(repo)
        if (
            not setting.data_class_explicit
            or setting.data_class != "public"
            or not config.dlp.provider_allowed(setting.data_class, DLP_PROVIDER)
        ):
            raise ValueError
        has_tightening = bool(setting.paths.private_paths or setting.paths.sensitive_paths)
        if has_tightening and not source_paths:
            raise ValueError
        if source_paths:
            path_verdict = dlp_policy.classify_paths(
                setting.data_class,
                setting.paths,
                source_paths,
                repo_root=repo_root,
            )
            if not path_verdict.confined or path_verdict.data_class != "public":
                raise ValueError
        effective = dlp_policy.stricter_class(effective, setting.data_class)
    if effective != "public" or not all(
        config.dlp.provider_allowed(effective, DLP_PROVIDER) for config in (original, merged)
    ):
        raise ValueError
    if any(
        dlp_policy.prompt_downgrade_class(form) or _INTERNAL_DOWNGRADE_RE.search(form)
        for form in draftscan.forms(prompt)
    ):
        raise ValueError


def _sensitive(text: str) -> bool:
    return any(EMAIL.search(form) for form in draftscan.forms(text)) or any(
        detector(text)
        for detector in (
            draftscan.count_secrets,
            draftscan.count_phones,
            draftscan.count_addresses,
            draftscan.count_national_ids,
        )
    )


def _request(
    ctx: LocalContext, args: argparse.Namespace, directory: Path, config: Config, terms: tuple[str, ...]
) -> bytes:
    prompt = (ctx.stdin or sys.stdin).read(MAX_PROMPT + 1)
    if not prompt.strip() or len(prompt.encode()) > MAX_PROMPT:
        raise ValueError
    source_paths = tuple(getattr(args, "source_path", None) or ())
    raw_root = getattr(args, "repo_root", None)
    repo_root = Path(raw_root) if raw_root is not None else None
    _check_class(
        directory,
        args.issue,
        args.data_class,
        prompt,
        source_paths=source_paths,
        repo_root=repo_root,
    )
    data = {
        "model": config.model,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": args.max_tokens,
        "stream": False,
    }
    body = json.dumps(data, separators=(",", ":"), ensure_ascii=False)
    for text in (prompt, body):
        if stdout_dlp.scan_for_secrets(text, deny_terms=terms).redacted or _sensitive(text):
            raise ValueError
    return body.encode()


def _reply(
    raw: bytes, key: str, terms: tuple[str, ...], inputs: int, outputs: int, config: Config
) -> tuple[str, int, int | None]:
    data = bounded.loads(raw, subq_transport.MAX_RESPONSE)
    content = data["choices"][0]["message"]["content"]
    if (
        "error" in data
        or not isinstance(content, str)
        or not content.strip()
        or len(content) > draftscan.MAX_FORM_CHARS
    ):
        raise ValueError
    redacted, _ = stdout_dlp.redact_text(content.replace(key, "[REDACTED]"), deny_terms=terms)
    if _sensitive(redacted) or key in redacted:
        redacted = "[REDACTED]"
    if "usage" not in data:
        return redacted, inputs + outputs, None
    usage = data["usage"]
    sent, received = usage["prompt_tokens"], usage["completion_tokens"]
    if type(sent) is not int or type(received) is not int or not 0 < sent <= inputs or not 0 < received <= outputs:
        raise ValueError
    total = usage.get("total_tokens", sent + received)
    if type(total) is not int or total != sent + received:
        raise ValueError
    return redacted, total, config.cost(sent, received)


def _complete(args: argparse.Namespace, config: Config, body: bytes, terms: tuple[str, ...]) -> str:
    # Price the complete JSON at one token per byte and reserve extra chat framing.
    inputs, outputs = len(body) + 64, args.max_tokens
    estimated = config.cost(inputs, outputs)
    usd = f"{estimated // MILLION}.{estimated % MILLION:06d}"
    broker = ApprovalBrokerClient()
    for attempt in range(MAX_ATTEMPTS):
        retry = attempt > 0
        tokens, actual = inputs + outputs, None
        with (
            kimi_budget.serialized(args.issue, prefix=BUDGET_PREFIX),
            kimi_budget.reserve(args.issue, tokens, retry, prefix=BUDGET_PREFIX) as reservation,
        ):
            receipt = broker.authorize_brokered_action(SCOPE, args.issue, usd, lease_id=args.lease_id)
            if receipt["lease_id"] != args.lease_id:
                raise ValueError
            try:
                key = subq_transport.get_key(config.project)
                if not key:
                    raise ValueError
                reservation.sent = True
                status, raw = subq_transport.post(config.base, body, key)
                if status == 200:
                    text, tokens, actual = _reply(raw, key, terms, inputs, outputs, config)
                    reservation.tokens = tokens
                    return text
                if status not in (429, 503) or attempt + 1 == MAX_ATTEMPTS:
                    raise ValueError
            finally:
                units = tokens if reservation.sent else 0
                kimi_budget.record(args.issue, units, retry, estimated, actual, args.lease_id, prefix=BUDGET_PREFIX)
        time.sleep(2**attempt)
    raise ValueError


def resolve_model(model: str | None, tier: str | None) -> str | None:
    if model is not None and tier is not None:
        raise ValueError("cannot specify both --model and --tier")
    if tier is not None:
        if tier not in TIER_MODELS:
            raise UnverifiedPricing
        return TIER_MODELS[tier]
    return model


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--issue", required=True, metavar="OWNER/REPO#N")
    parser.add_argument("--lease-id", help="required for every paid request")
    parser.add_argument("--print-budget-id", action="store_true", help="print the task budget ID and exit offline")
    parser.add_argument(
        "--data-class", choices=agentsfile.DATA_CLASSES, help="may only restrict the agents.yaml classification"
    )
    selector = parser.add_mutually_exclusive_group()
    selector.add_argument("--model", help="pinned model with configured rates in subq.json")
    selector.add_argument(
        "--tier",
        choices=tuple(TIER_MODELS),
        help="SubQ tier alias (savant, legacy); mutually exclusive with --model",
    )
    parser.add_argument(
        "--source-path",
        action="append",
        help="repo-relative source file path for sub-repo path-policy verification (repeatable; requires --repo-root)",
    )
    parser.add_argument("--repo-root", help="repository root directory for --source-path confinement checks")
    parser.add_argument("--max-tokens", type=int, default=4096, help="maximum output tokens (default 4096)")


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    try:
        task_id = kimi_budget.budget_id(args.issue, prefix=BUDGET_PREFIX)
        if args.print_budget_id:
            ctx.say(task_id)
            return 0
        if ctx.dry_run or not re.fullmatch("[0-9a-f]{32}", args.lease_id or "") or not 1 <= args.max_tokens <= 200000:
            raise ValueError
        directory = account_home() / ".config" / "safo"
        selected_model = resolve_model(args.model, getattr(args, "tier", None))
        config = _config(directory, selected_model)
        terms = stdout_dlp.load_private_terms_from_env(ctx.env)
        body = _request(ctx, args, directory, config, terms)
        for line in _complete(args, config, body, terms).splitlines():
            ctx.say(line)
        return 0
    except UnverifiedPricing:
        ctx.warn("SubQ request refused: unknown model or rates missing, invalid or below verified price floors")
        return 2
    except Exception:
        # Neither vendor errors nor malformed configuration may reach the terminal.
        ctx.warn("SubQ request refused or failed")
        return 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="safo-subq-run", allow_abbrev=False)
    add_arguments(parser)
    ctx = LocalContext(sys.stdout, os.environ, dt.datetime.now(dt.UTC), err=sys.stderr)
    return run(ctx, parser.parse_args(argv))
