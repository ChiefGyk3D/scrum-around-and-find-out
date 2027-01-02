# SPDX-License-Identifier: Apache-2.0
"""One bounded, public-only, nonstreaming OpenRouter request. Every attempt spends a fresh broker debit."""

from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import os
import re
import sys
import time
import unicodedata
from decimal import ROUND_CEILING, Decimal
from pathlib import Path
from typing import Any

from safo import agentsfile, bounded, dlp_policy, draftscan, kimi_budget, openrouter_transport, output, stdout_dlp
from safo.approvalbroker.client import ApprovalBrokerClient
from safo.context import LocalContext
from safo.modes.budgets import account_home
from safo.openrouter_config import MILLION, TIERS, Config, UnverifiedPricing, load_config

SCOPE = "openrouter-api-overflow"
DLP_PROVIDER = "openrouter"
BUDGET_PREFIX = "openrouter"
MAX_PROMPT = 65536
# Leave room under draftscan's 80,000-character limit for typical replies.
# Token length varies, so the raw and normalized character checks still apply.
MAX_TOKENS = 16_384
_TERMINAL_CONTROLS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
MAX_ATTEMPTS = 3
EMAIL = re.compile(r"[\w.+%-]{1,128}@[\w.-]{1,253}\.\w+")
_INTERNAL_DOWNGRADE_RE = re.compile(r"(?im)^[ \t]*(?:data[-_ ]class|sensitivity|classification)[ \t]*:[ \t]*internal\b")


def _checked_forms(text: str) -> list[str]:
    # Refuse expansion beyond the shared scanner's normalization limit, even
    # when the raw input fits. Otherwise an unchecked suffix could be sent.
    decoded = html.unescape(html.unescape(text))
    if len(unicodedata.normalize("NFKC", decoded)) > draftscan.MAX_FORM_CHARS:
        raise ValueError
    return draftscan.forms(text)


def _check_class(directory: Path, issue: str, trusted: str | None, prompt: str) -> None:
    base = directory / "agents.yaml"
    merged, raw = agentsfile.load_with_base(base, directory / "agents.local.yaml")
    # Validate the same base snapshot independently so an overlay cannot supply or repair a binding.
    original = agentsfile.parse_agents(raw, str(base), base_dir=directory)
    repo = issue.split("#")[0]
    effective = original.repo_setting(repo).data_class
    if trusted is not None:
        effective = dlp_policy.stricter_class(effective, trusted)
    for config in (original, merged):
        setting = config.repo_setting(repo)
        if (
            not setting.data_class_explicit
            or setting.data_class != "public"
            or not config.dlp.provider_allowed(setting.data_class, DLP_PROVIDER)
            or setting.paths.private_paths
            or setting.paths.sensitive_paths
        ):
            raise ValueError
        effective = dlp_policy.stricter_class(effective, setting.data_class)
    if effective != "public" or not all(
        config.dlp.provider_allowed(effective, DLP_PROVIDER) for config in (original, merged)
    ):
        raise ValueError
    if any(
        dlp_policy.prompt_downgrade_class(form) or _INTERNAL_DOWNGRADE_RE.search(form)
        for form in _checked_forms("\n".join(prompt.splitlines()))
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
) -> tuple[str, bytes]:
    prompt = (ctx.stdin or sys.stdin).read(MAX_PROMPT + 1)
    if not prompt.strip() or len(prompt.encode()) > MAX_PROMPT:
        raise ValueError
    _check_class(directory, args.issue, args.data_class, prompt)
    data = {
        "model": config.model,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": args.max_tokens,
        "stream": False,
        "provider": {
            "max_price": {
                "prompt": config.input_rate / MILLION,
                "completion": config.output_rate / MILLION,
                "request": 0,
            },
        },
    }
    body = json.dumps(data, separators=(",", ":"), ensure_ascii=False)
    for text in (prompt, body):
        if any(
            stdout_dlp.scan_for_secrets(form, deny_terms=terms).redacted for form in _checked_forms(text)
        ) or _sensitive(text):
            raise ValueError
    return prompt, body.encode()


def _reply(data: dict[str, Any], key: str, terms: tuple[str, ...]) -> str:
    content = data["choices"][0]["message"]["content"]
    if (
        "error" in data
        or not isinstance(content, str)
        or not content.strip()
        or len(content) > draftscan.MAX_FORM_CHARS
    ):
        raise ValueError
    redacted, _ = stdout_dlp.redact_text(content.replace(key, "[REDACTED]"), deny_terms=terms)
    # Removing controls can join fragments, so scan the resulting text.
    redacted = _TERMINAL_CONTROLS.sub("", redacted)
    if not redacted.strip():
        raise ValueError
    forms = _checked_forms(redacted)
    if any(key in form or stdout_dlp.scan_for_secrets(form, deny_terms=terms).redacted for form in forms) or _sensitive(
        redacted
    ):
        return "[REDACTED]"
    return redacted


def _usage(data: dict[str, Any], inputs: int, outputs: int, config: Config) -> tuple[int, int | None]:
    if "usage" not in data:
        return inputs + outputs, None
    usage = data["usage"]
    sent, received = usage["prompt_tokens"], usage["completion_tokens"]
    if type(sent) is not int or type(received) is not int or not 0 < sent <= inputs or not 0 < received <= outputs:
        raise ValueError
    total = usage.get("total_tokens", sent + received)
    if type(total) is not int or total != sent + received:
        raise ValueError
    # Routing ceilings are not observed spend. Record actual cost only if reported.
    if "cost" not in usage:
        return total, None
    cost = bounded.number(usage["cost"])
    if cost is None:
        raise ValueError
    actual = int((Decimal(str(cost)) * MILLION).to_integral_value(rounding=ROUND_CEILING))
    if actual > config.cost(inputs, outputs):
        raise ValueError
    return total, actual


def _complete(args: argparse.Namespace, config: Config, prompt: str, body: bytes, terms: tuple[str, ...]) -> str:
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
                key = openrouter_transport.get_key(config.project, config.config, config.secret)
                if not key or any(key in form for form in draftscan.forms(prompt) + draftscan.forms(body.decode())):
                    raise ValueError
                reservation.sent = True
                status, raw = openrouter_transport.post(body, key)
                if status == 200:
                    data = bounded.loads(raw, openrouter_transport.MAX_RESPONSE)
                    # Settle valid usage even when the scanner must refuse the reply.
                    tokens, actual = _usage(data, inputs, outputs, config)
                    reservation.tokens = tokens
                    return _reply(data, key, terms)
                if status not in (429, 503) or attempt + 1 == MAX_ATTEMPTS:
                    raise ValueError
            finally:
                units = tokens if reservation.sent else 0
                kimi_budget.record(args.issue, units, retry, estimated, actual, args.lease_id, prefix=BUDGET_PREFIX)
        time.sleep(2**attempt)
    raise ValueError


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--issue", required=True, metavar="OWNER/REPO#N")
    parser.add_argument("--lease-id", help="required for every paid request")
    parser.add_argument("--print-budget-id", action="store_true", help="print the task budget ID and exit offline")
    parser.add_argument(
        "--data-class", choices=agentsfile.DATA_CLASSES, help="may only restrict the agents.yaml classification"
    )
    selector = parser.add_mutually_exclusive_group()
    selector.add_argument("--model", help="approved OpenRouter model ID")
    selector.add_argument(
        "--tier",
        choices=TIERS,
        help="route automatically or use the configured pinned model",
    )
    parser.add_argument(
        "--max-tokens", type=int, default=4096, help=f"maximum output tokens (1 to {MAX_TOKENS}, default 4096)"
    )


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    try:
        task_id = kimi_budget.budget_id(args.issue, prefix=BUDGET_PREFIX)
        if args.print_budget_id:
            ctx.say(task_id)
            return 0
        if (
            ctx.dry_run
            or not re.fullmatch("[0-9a-f]{32}", args.lease_id or "")
            or not 1 <= args.max_tokens <= MAX_TOKENS
        ):
            raise ValueError
        directory = account_home() / ".config" / "safo"
        config = load_config(directory, args.model, args.tier)
        terms = stdout_dlp.load_private_terms_from_env(ctx.env)
        prompt, body = _request(ctx, args, directory, config, terms)
        for line in _complete(args, config, prompt, body, terms).splitlines():
            output.write_tabbed(ctx.out, line)
        return 0
    except UnverifiedPricing:
        ctx.warn("OpenRouter request refused: unknown model or invalid price limits")
        return 2
    except Exception:
        # Neither vendor errors nor malformed configuration may reach the terminal.
        ctx.warn("OpenRouter request refused or failed")
        return 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="safo-openrouter-run", allow_abbrev=False)
    add_arguments(parser)
    ctx = LocalContext(sys.stdout, os.environ, dt.datetime.now(dt.UTC), err=sys.stderr)
    return run(ctx, parser.parse_args(argv))
