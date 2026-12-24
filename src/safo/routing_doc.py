# SPDX-License-Identifier: Apache-2.0
# ruff: noqa: E501
"""Render docs/routing.md from agents.yaml. The page is generated; a `--check` test keeps it from drifting."""

from __future__ import annotations

from safo.agentsfile import AgentsFile

METER_LABELS = {
    "five_hour": "the 5-hour window",  # kept: a custom agents file may still carry a threshold on it
    "weekly": "the weekly window",
    "monthly_percent": "the month's AI credits",
}

FINAL_ROUTING_TABLE = """## Routing table

Use `class: live-host` only for work that needs network access, a live host, or a real install. Keep ordinary code work in its usual class. `live-host` routes to Claude (C) in every pace mode and never reaches the cyber tier.

For current implementation and review routes use the Antigravity and Codex assignments above.

### Historical screening results

The following recommendations describe the earlier Claude Code setup. Screening used five briefs per cell. The pace column is a manual lead policy, not an enforced route: `safo route` does not read Claude pace and evaluates only the `agents.yaml` thresholds, so the lead applies this column. It says what changes when Claude weekly pace (used percent divided by elapsed percent) is 0.9x or higher; the lead leans further above 1.0x. Codex uses the Pro plan's weekly quota only; OpenAI prices and quota use were not measured.

| Task class | Recommended | Fallback | Pace rule (0.9x or higher) | Evidence |
|---|---|---|---|---|
| Public voice copy | Astra or Sonnet (both viable). Codex path: output verbatim, owner reviews. Sonnet path: voice skill, and the voice brief says "no hashtags unless the brief asks" | The other of the two. Sol never won; Luna won once but missed a length rule (46 words against 60 to 100) | Codex Astra first; no change otherwise | MEASURED at n = 5, owner picked the top pick per brief only (blind): Astra 2, Sonnet 2, Luna 1, Sol 0. No winner at this n |
| Internal text (issue/PR bodies, triage, digests, status) | llm-local first: gemma4:12b for faithfulness-critical, qwen3.5:4b for classification and short summaries; code does grouping and counts [T01, X01-X03] | Claude Haiku, checked by Sonnet | No change (local is free); keep lead messages short [I07] | strong for local shapes (592 synthetic calls); thin for Haiku fallback |
| Implementer code, well-specified | All candidates passed 5/5 (Sonnet, Astra, Sol): choose by cost and quota. Codex first at 0.9x or higher pace; Haiku or Sonnet otherwise | Claude Sonnet | Codex first for specified work; Haiku applier; no new Sonnet implementers [I07, M04] | MEASURED (screening), non-separating: tasks too easy. Cost per cell: Sonnet about $0.88 list; Astra about 185K to 220K tokens, Sol about 215K to 385K |
| Implementer code, integration or ambiguous | Claude Sonnet [I10] | Codex (Astra or Sol) | Keep on Claude only if judgment-heavy; otherwise Codex [I08] | thin: the bake-off tasks were well-specified, so this row is not tested |
| Code review (non-security) | Claude Sonnet reviewer, Codex second review [R03, I10] | Haiku for mechanical checks [SAFO personas.md] | Second reviews go to Codex at 0.9x or higher [R03] | thin (cost per run strong, finding quality per model none) |
| Adversarial security review | gpt-6-sol with `--cyber-access-program daybreak_blue` and `-c daybreak=true`, bounded rounds [S01-S04]. Default by rule | None active; ask first. Reserve is flagged for a harder test (see recall result). Models that offer daybreak_blue: gpt-reserve, gpt-6-sol, gpt-6-luna, gpt-5.6-*; NOT gpt-6.2-sol, gpt-6.2-astra, gpt-6.1-terra [F12] | No change: always Daybreak, pace or not [S01] | MEASURED (screening) but ceiling effect (synthetic repo is easy): 17 seeded defects, 8 decoys. All arms 17/17. Reserve 0 decoy hits, 9 unmatched (626K tokens); Daybreak Blue 3 decoy hits, 12 unmatched (2.37M tokens); plain Sonnet 11 decoy hits, 22 unmatched (about $2.87). Unmatched not adjudicated. The Sonnet arm had no cyber flag, so it is not a cyber-tier comparison |
| Design and judgment (design, threat model, decisions) | Claude lead and Sonnet drafting; the owner decides [D06, D07] | Opus or Fable: NOT benchmarked, owner-gated per use, only for more complicated projects, with a named project and a reason | Stays on Claude; keep reports short | thin: Sonnet only (5 outputs); Opus and Fable cells not run (separate owner approval needed). Their value over Sonnet is NOT MEASURED |
| Lead and coordination | Claude Sonnet lead, short messages, fresh session at natural pauses [L01, L05] | none | Shorten messages; waits go to background [L04] | strong for cost shape (L01-L03); none for quality of an alternative lead [G08] |
| Cheap mechanical edits | All candidates passed 5/5 (Haiku, Luna, Reserve): choose by cost and quota. Codex first at 0.9x or higher pace (Luna or Reserve); Haiku or Sonnet otherwise | Claude Sonnet | Codex first; Haiku applier of Codex diffs [M04] | MEASURED (screening), non-separating: tasks too easy. Haiku about $0.20 per cell list; Luna about 113K to 143K tokens, Reserve about 100K to 156K |
| Text-in/text-out local work | gemma4:12b (131072) default; qwen3.5:4b (8192, under about 6k tokens) for classification and short summaries [X01-X04] | Claude Haiku, checked by Sonnet | No change (zero cost); overflow may go to the runner's server [X07] | strong on synthetic prompts, medium confidence; calibration gate not found [X06, G09] |

## Model coverage notes

- Haiku: cheap edits, text fallback; price in F04.
- Sonnet was the implementer, reviewer and lead in the sample, with 98% of recent turns [F03]; viable for voice with the no-hashtag line.
- Opus and Fable: not benchmarked, owner-gated per use, for more complicated projects only, with a named project and reason; list prices about 2x and 4x Sonnet per token [F04].
- Astra: implementer and voice candidate, passed 5/5, won 2 voice briefs; no daybreak tier.
- Sol: passed 5/5 implementer; never won voice; no daybreak tier here.
- Terra: no result; no daybreak tier.
- Luna: cheap tier 5/5; won 1 voice brief, missed a length rule once; daybreak-capable.
- Reserve: cheap tier 5/5; most precise on recall; daybreak-capable; flagged for a harder test.
- gpt-6-sol with both daybreak flags: security default [S01].
- Local: gemma4:12b, qwen3.5:4b [X01]; qwen3:14b not adopted [X02].

## Still thin after the bake-off

1. Design and judgment: Opus and Fable cells not run; needs separate owner approval per use.
2. Lead model quality: no data (G08).
3. Recall: ceiling effect, so a harder seeded repo is needed; Reserve vs Daybreak precision is not settled, and unmatched findings are not adjudicated.
4. Cheap and implementer: non-separating; harder tasks needed to rank.
5. Voice: n = 5, top pick per brief only, no full rankings.
6. Integration or ambiguous implementer work: not tested.
"""


def _names(doc: AgentsFile, ids: tuple[str, ...], empty: str = "none") -> str:
    return ", ".join(f"{doc.agent(i).name}" for i in ids) or empty


def render_cyber_tier_rule() -> list[str]:
    """The cyber-tier rule (#721). Kept in its own function so a change to the table above merges cleanly."""
    from safo.cyber_tier import CYBER_CLASSES

    classes = ", ".join(f"`{c}`" for c in sorted(CYBER_CLASSES))
    return [
        "## The cyber tier is for security work",
        "",
        "The cyber-tier model (the Daybreak tier) and the cyber program flag are for security review, adversarial",
        "review and the reports that come out of that work: findings reports, review tables, suggestions and",
        "remediation advice for a reviewed change, and handoffs about it. They are never used for general writing",
        "that is not security work (docs, unrelated issue and pull request text, copy, voice, drafts, summaries,",
        "design text) or for code implementation. A class is judged by its purpose, not its verb.",
        "",
        "The rule is enforced in both directions. A non-security class may never reach the cyber tier. A security",
        "class may reach ONLY the cyber tier: every agent in its prefer list, fallback list, reviewers and every",
        "pace-list target reachable from them, at any depth, must carry the approved cyber-tier model, it may have",
        "no local model, and it needs at least one such agent. A security shape with an empty or missing model, or",
        "any general agent, is refused at load and at resolve. When the cyber tier is short of headroom the resolver",
        "stops and reports; it never falls back to a general agent.",
        "",
        f"The one list of allowed classes is `CYBER_CLASSES` in `src/safo/cyber_tier.py`: {classes}. A new class is",
        "not allowed until it is added there. It is enforced when `agents.yaml` loads (a non-security shape that names",
        "the cyber model or flag, directly or through an agent, a reviewer or a pace list, is refused by shape name),",
        "in `safo route` (it stops and reports, and never falls through to the cyber tier when every other agent is",
        "short of headroom), in `safo-codex-run` (both daybreak flags are added for these classes only and never dropped from",
        "them; a cyber-tier override in the environment is refused for any other class) and in the pace route.",
        "",
        "Only Codex wrapper agents may declare `cyber_argv`; the declaration must contain exactly the two canonical flag pairs, and local endpoints cannot run on the cyber tier. The wrapper checks options only before the first `--`.",
        "",
    ]


def render_routing(doc: AgentsFile) -> str:
    lines = [
        "# Routing",
        "",
        "> Generated from `agents.yaml` by `scripts/gen_routing.py`. Do not edit this page: edit `agents.yaml` and run",
        "> `python scripts/gen_routing.py --write`. `safo route <shape>` applies these rules to the live headroom",
        "> that `safo usage` measures; see [Usage](usage.md). How to brief each agent is in",
        "> [Agent profiles](profiles.md). The free-tier and paid gates for Gemini are in [Gemini](gemini.md).",
        "",
        "## Task shapes",
        "",
        "Find the shape of the task, then take the first agent that has headroom. The reviewer is never the author.",
        "",
        "| Shape | What it is | Prefer | Fallback | Reviewer |",
        "|---|---|---|---|---|",
    ]
    for s in doc.shapes:
        what = s.description + (f" {s.note}" if s.note else "")
        lines.append(
            f"| `{s.name}` | {what} | {_names(doc, s.prefer)} | {_names(doc, s.fallback)} | {_names(doc, s.reviewer)} |"
        )
    lines += ["", "## When an agent is short of headroom", ""]
    if doc.thresholds:
        for t in doc.thresholds:
            agent, then = doc.agent(t.agent).name, doc.agent(t.then).name
            lines.append(f"- {agent} above {t.above:g}% of {METER_LABELS[t.meter]}: use {then} instead.")
    else:
        lines.append("- No thresholds are set.")
    lines += ["", "## The agents", ""]
    for a in doc.agents:
        lines += [f"### {a.name}", "", a.role, ""]
        if a.approval_required:
            lines += ["Needs the maintainer's OK before it is used.", ""]
        if a.limits:
            lines += ["Limits:", ""] + [f"- {k.replace('_', ' ')}: {v}" for k, v in a.limits] + [""]
        if a.strengths:
            lines += ["Strengths:", ""] + [f"- {x}" for x in a.strengths] + [""]
        if a.constraints:
            lines += ["Constraints:", ""] + [f"- {x}" for x in a.constraints] + [""]
        if a.endpoints:
            lines += ["Endpoints (placeholders here; real ones go in the git-ignored local file):", ""]
            for e in a.endpoints:
                shared = "; shared with production" if e.shared_with_production else ""
                protected = f"; protected, never evicted: {', '.join(e.protected_models)}" if e.protected_models else ""
                pinned = ", ".join(f"{name}={n}" for name, n in e.loaded_num_ctx)
                ctx = f"send exactly the loaded num_ctx ({pinned})" if pinned else f"num_ctx at most {e.num_ctx_max}"
                demand = (
                    f"; on demand (keep_alive {e.keep_alive}): {', '.join(e.on_demand_models)}" if e.keep_alive else ""
                )
                lines.append(
                    f"- `{e.id}` at `{e.url}`: roles {', '.join(e.roles)}; allowed models {', '.join(e.models)}; "
                    f"{ctx}; think {'on' if e.think else 'off'} by default{demand}{shared}{protected}"
                )
                if e.note:
                    lines.append(f"  - {e.note}")
            lines.append("")
    lines += render_cyber_tier_rule()
    if doc.rules_of_thumb:
        lines += ["## Rules of thumb", ""] + [f"- {x}" for x in doc.rules_of_thumb] + [""]
    lines += [*FINAL_ROUTING_TABLE.splitlines(), ""]
    lines += [
        "## Record model outcomes",
        "",
        "Record the model for each finished task with `safo outcome add --model MODEL`. The field is optional, so "
        "legacy and unknown-model records remain valid; `safo usage --report` groups future evidence by agent and model. "
        "For an owner-gated Opus or Fable use, the optional gated-use flags record project, reason, first-pass CI "
        "result, review findings count, and rework rounds with the outcome. This real-use log replaces a synthetic "
        "Opus and Fable benchmark (owner decision 2026-11-28).",
        "",
    ]
    return "\n".join(lines).rstrip("\n") + "\n"
