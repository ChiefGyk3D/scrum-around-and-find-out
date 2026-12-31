# SPDX-License-Identifier: Apache-2.0
"""One bounded, nonstreaming Kimi request. Every attempt spends a fresh broker debit."""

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

from safo import agentsfile, bounded, dlp_policy, draftscan, kimi_budget, kimi_transport, stdout_dlp, trust
from safo.approvalbroker.client import ApprovalBrokerClient
from safo.context import LocalContext
from safo.modes.budgets import account_home

SCOPE = "kimi-api-overflow"
MAX_PROMPT = 65536
MAX_ATTEMPTS = 3
MILLION = 1_000_000
EMAIL = re.compile(r"[\w.+%-]{1,128}@[\w.-]{1,253}\.\w+")


@dataclass(frozen=True)
class Config:
    model: str
    base: str
    project: str
    input_rate: int
    output_rate: int

    def cost(self, inputs: int, outputs: int) -> int:
        return (self.input_rate * inputs + self.output_rate * outputs + MILLION - 1) // MILLION


def _config(directory: Path, model: str | None) -> Config:
    data = bounded.loads(trust.read_trusted_regular_file(directory / "kimi.json", 65536))
    if not isinstance(data, dict) or data.keys() - {"model", "prices", "base", "allowed_bases", "doppler_project"}:
        raise ValueError
    selected = data["model"] if model is None else model
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", selected):
        raise ValueError
    prices = data["prices"][selected]
    if set(prices) != {"input", "output"} or any(type(n) is not int or not 0 < n <= 10**12 for n in prices.values()):
        raise ValueError
    base = data.get("base", kimi_transport.DEFAULT_BASE)
    allowed = data.get("allowed_bases", [kimi_transport.DEFAULT_BASE])
    if not isinstance(allowed, list) or not all(isinstance(item, str) for item in allowed):
        raise ValueError
    kimi_transport.validate_base(base, tuple(allowed))
    project = data.get("doppler_project", "ai-keys")
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", project):
        raise ValueError
    return Config(selected, base, project, prices["input"], prices["output"])


def _check_class(directory: Path, issue: str, trusted: str | None, prompt: str) -> None:
    policy = dlp_policy.DlpPolicy()
    base, local = directory / "agents.yaml", directory / "agents.local.yaml"
    if os.path.lexists(base) or os.path.lexists(local):
        agents = agentsfile.load_agents_merged(base, local)
        policy = agents.dlp
        setting = agents.repo_setting(issue.split("#")[0])
        if trusted is None:
            trusted = setting.data_class
        elif setting.data_class_explicit:
            if not policy.provider_allowed(setting.data_class, SCOPE):
                raise ValueError
            trusted = dlp_policy.stricter_class(trusted, setting.data_class)
    if trusted not in agentsfile.CLOUD_DATA_CLASSES or not policy.provider_allowed(trusted, SCOPE):
        raise ValueError
    if any(dlp_policy.prompt_downgrade_class(form) for form in draftscan.forms(prompt)):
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
    _check_class(directory, args.issue, args.data_class, prompt)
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
    data = bounded.loads(raw, kimi_transport.MAX_RESPONSE)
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
        with kimi_budget.serialized(args.issue):
            kimi_budget.check(args.issue, tokens, retry)
            receipt = broker.authorize_brokered_action(SCOPE, args.issue, usd, lease_id=args.lease_id)
            if receipt["lease_id"] != args.lease_id:
                raise ValueError
            try:
                key = kimi_transport.get_key(config.project)
                if not key:
                    raise ValueError
                status, raw = kimi_transport.post(config.base, body, key)
                if status == 200:
                    text, tokens, actual = _reply(raw, key, terms, inputs, outputs, config)
                    return text
                if status not in (429, 503) or attempt + 1 == MAX_ATTEMPTS:
                    raise ValueError
            finally:
                kimi_budget.record(args.issue, tokens, retry, estimated, actual, args.lease_id)
        time.sleep(2**attempt)
    raise ValueError


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--issue", required=True, metavar="OWNER/REPO#N")
    parser.add_argument("--lease-id", help="required for every paid request")
    parser.add_argument("--print-budget-id", action="store_true", help="print the task budget ID and exit offline")
    parser.add_argument(
        "--data-class", choices=agentsfile.DATA_CLASSES, help="trusted classification, defaults to agents.yaml"
    )
    parser.add_argument("--model", help="model with configured rates in kimi.json")
    parser.add_argument("--max-tokens", type=int, default=4096, help="maximum output tokens (default 4096)")


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    try:
        task_id = kimi_budget.budget_id(args.issue)
        if args.print_budget_id:
            ctx.say(task_id)
            return 0
        if ctx.dry_run or not re.fullmatch("[0-9a-f]{32}", args.lease_id or "") or not 1 <= args.max_tokens <= 200000:
            raise ValueError
        directory = account_home() / ".config" / "safo"
        config = _config(directory, args.model)
        terms = stdout_dlp.load_private_terms_from_env(ctx.env)
        body = _request(ctx, args, directory, config, terms)
        for line in _complete(args, config, body, terms).splitlines():
            ctx.say(line)
        return 0
    except Exception:
        # Neither vendor errors nor malformed configuration may reach the terminal.
        ctx.warn("Kimi request refused or failed")
        return 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="safo-kimi-run", allow_abbrev=False)
    add_arguments(parser)
    ctx = LocalContext(sys.stdout, os.environ, dt.datetime.now(dt.UTC), err=sys.stderr)
    return run(ctx, parser.parse_args(argv))
