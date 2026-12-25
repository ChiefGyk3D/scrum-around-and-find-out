# Routing

> Generated from `agents.yaml` by `scripts/gen_routing.py`. Do not edit this page: edit `agents.yaml` and run
> `python scripts/gen_routing.py --write`. `safo route <shape>` applies these rules to the live headroom
> that `safo usage` measures; see [Usage](usage.md). How to brief each agent is in
> [Agent profiles](profiles.md). The free-tier and paid gates for Gemini are in [Gemini](gemini.md).

## Task shapes

Find the shape of the task, then take the first agent that has headroom. The reviewer is never the author.

| Shape | What it is | Prefer | Fallback | Reviewer |
|---|---|---|---|---|
| `research` | Find out how something works or what exists; no code to merge. | Codex | Antigravity (Gemini) | Antigravity (Gemini), Codex |
| `public-source-research` | Find out what public sources say about an organization, a product, a CVE, a vendor change or a public document, each claim tied to its URL. Public material only, authorized and defensive, never about a private individual. Free tier only, and only for public material: its prompts may be used for training and read by people. A 429 or a spent local quota sends the work to the fallback and never to paid Gemini; paid use is disabled (docs/gemini.md). Every cited claim is checked at its source before it is used. | Gemini (free tier, public-source research) | Antigravity (Gemini) | Codex |
| `plan-writing` | Turn a spec into a plan another agent can build from. | Codex | Antigravity (Gemini) | Antigravity (Gemini), Codex |
| `integration-code` | Code that touches several files of an existing codebase. | Codex | Antigravity (Gemini) | Antigravity (Gemini), Codex |
| `well-specified-code` | Code from a complete plan with the files, the change and the test all named. Review both the plan and the implementation. | Codex | Antigravity (Gemini) | Antigravity (Gemini), Codex |
| `small-mechanical-pr` | A small pull request with an exact change. | Antigravity (Gemini) | Codex | Codex, Antigravity (Gemini) |
| `security-sensitive-design` | A design whose mistakes expose a secret or widen access. Opus only with the maintainer's OK and the reason stated. | Claude lead | none | Codex |
| `threat-model` | A threat model for an AI-facing change: assets, actors, trust boundaries, ranked risks, a mitigation and a verification for each, and the Threat Dragon file. The draft is evidence for the maintainer to read, not a verdict. Opus only with the maintainer's OK and the reason stated. Codex reviews, so it never drafts. The file's shape is checked by git-your-ship-together's threat-model workflow; whether it is true of the system is a person's call. | Claude Sonnet | none | Codex |
| `security-sensitive-code` | Code whose mistakes expose a secret, widen access or replay a mutation, including security code transcribed from a plan. Both reviews are required before merge, a Sonnet review of the diff and a Codex adversarial review on gpt-6-sol with --cyber-access-program daybreak_blue and -c daybreak=true. | Claude Sonnet | none | Codex, Claude Sonnet |
| `ops-runbook` | A runbook or operational procedure someone will follow on a live system. | Antigravity (Gemini) | none | Codex |
| `adversarial-review` | Try to break a finished change and its claims. Cyber tier only, in both directions. No fallback and no general reviewer; when the cyber tier is short of headroom, stop and report. | Codex (cyber tier) | none | none |
| `ci-log-summary` | Summarize CI logs or test output for review. Cloud fallback applies only with explicit --data-class public or internal; private and sensitive logs stay local even during Ollama outages. | Local LLM (Ollama) | Antigravity (Gemini) | Codex |
| `issue-triage` | Draft a triage (kind, priority, effort) for issues. Only field values a reviewer checked are applied, never the draft's verdicts. Cloud fallback requires explicit --data-class public or internal; private and sensitive issues stay local. | Local LLM (Ollama) | Antigravity (Gemini) | Codex |
| `changelog-draft` | A first draft of a changelog fragment or a commit message. Cloud fallback requires explicit --data-class public or internal; private and sensitive drafts stay local. | Local LLM (Ollama) | Antigravity (Gemini) | Codex |
| `docs-proofread` | A proofreading pass over documentation: typos, broken sentences, inconsistent terms. Cloud fallback requires explicit --data-class public or internal; private and sensitive docs stay local. | Local LLM (Ollama) | Antigravity (Gemini) | Codex |
| `duplicate-issue-search` | Recommend an embedding-search route; local run does not execute embedding or similarity search. Cloud fallback requires explicit --data-class public or internal; private and sensitive searches stay local. | Local LLM (Ollama) | Antigravity (Gemini) | Codex |
| `project-retrieval` | Find the passages in the project's docs and the issues that bear on a question, with their sources. RAG returns sources, not verdicts. The reviewer checks the passages and answers. The answer is checked against the source, never taken from the retrieval alone. | RAG (retrieval over project docs and issues) | Antigravity (Gemini) | Codex |
| `status-headline` | An optional fixed prose clause for a status update; code renders the groups and the entire count sentence. Used only if it is one plain line whose numbers are the computed counts; otherwise the template line is posted. It stays local; if it is posted publicly under the maintainer's name it becomes prose-in-voice work instead. | Local LLM (Ollama) | none | The maintainer |
| `prose-in-voice` | Non-technical, public-facing language that must sound human and in the maintainer's voice (greetings, jokes and roast copy, social posts, captions, scripts). The maintainer's judgment from his own use, not a benchmark. The voice rules have been exported and used through Codex since 2026-11-08. Codex with the skill is the fallback. A draft until the maintainer approves it. For public README or docs prose, technical-docs owns the technical correctness and only the voice pass is this shape. | ChatGPT (general models) | Codex | The maintainer |
| `prompt-language-for-local-llm` | The language and patterns that steer a local model (system-prompt wording, angle pools, formats, few-shot exemplars, banned phrases, fallback banks). Ollama runs the generation, ChatGPT authors the wording, Codex integrates it as data and measures the local output (repetition, adherence), and the maintainer approves public copy. | ChatGPT (general models) | Antigravity (Gemini) | Codex, The maintainer |
| `technical-docs` | Technical documentation and reference pages. When the page is a runbook or procedure someone follows on a live system, ops-runbook wins; it has the same chain. For public README or docs prose, Antigravity drafts the technical content and Codex checks it, and only the voice pass is prose-in-voice language work. | Antigravity (Gemini) | none | Codex |
| `decision` | A trade-off, or anything that touches hardware. The lead frames the options and recommends; the maintainer decides. Opus only with the maintainer's OK and the reason stated. | The maintainer | none | none |

## When an agent is short of headroom

- Copilot (pull request review) above 70% of the month's AI credits: use Antigravity (Gemini) instead.

## The agents

### Claude lead

Plans, splits work into cards, hands out briefs, reviews results and keeps the board current.

Limits:

- plan: the Claude plan allowance, read in the client

Strengths:

- Holds the whole picture and the maintainer's standing rules.

Constraints:

- Does not merge. Opus is used only with the maintainer's OK and the reason stated.

### Claude Sonnet

Implementation and review when Claude Code is explicitly selected.

Limits:

- plan: counts against the Claude plan; cheap enough to run in parallel

Strengths:

- Integration code that touches several files and an existing codebase.
- Code from prose, every task review (a review with no memory of the work), and ops runbooks.
- Builds security-sensitive code; a Codex adversarial review attacks it before merge.

Constraints:

- Needs a complete brief; does not pick its own scope.

### Claude Haiku

Mechanical code from a complete spec, and single-file edits with an exact before and after.

Limits:

- plan: negligible against the Claude plan

Strengths:

- Cheap and fast for work with no judgment in it.
- Transcribes a plan's code exactly, including the plan's own bugs: a redirect that carried the auth token to another host shipped in the plan's code and was caught in review.

Constraints:

- Anything that needs the word "decide" is not a Haiku task.
- Transcribed security code still gets a Sonnet review plus a Codex adversarial review.

### Claude Opus

A judgment problem a Sonnet agent failed twice on, or a whole-branch review of something risky.

Needs the maintainer's OK before it is used.

Limits:

- plan: burns the plan several times faster than Sonnet

Strengths:

- The hardest design judgment.

Constraints:

- Only for a more complicated named project, with the maintainer's OK per use and the reason stated; never upgraded silently.

### Claude Fable

An owner-gated judgment model whose added value over Sonnet has not been measured.

Needs the maintainer's OK before it is used.

Limits:

- plan: about twice Opus per token; Opus is about twice Sonnet per token, from the 2026-11-25 price report

Constraints:

- Only for a more complicated named project, with the maintainer's OK per use and the reason stated; never upgraded silently.
- What Fable adds over Sonnet is not measured.

### Antigravity (Gemini)

Implementation and independent review through safo-agy-run.

Limits:

- plan: Antigravity shared Gemini quota

### Codex

Research, plans, implementation and independent review alongside Antigravity.

Limits:

- weekly window: Pro weekly percent used, read from the session files; there is no five-hour quota gate

Strengths:

- Adversarial review is a strong second reviewer: it found three real issues in one pull request.
- Adversarial review found a high-severity issue the Sonnet reviews missed on two security-sensitive changes the same day: mutation replay after an ambiguous failure, and an authenticated-scan claim with no proof of sign-in.
- Writes long plans; a plan it wrote still needs a preflight scan before anyone builds from it.

Constraints:

- General models Astra (gpt-6.2-astra), Sol (gpt-6.2-sol) and Terra (gpt-6.1-terra) are not eligible for daybreak_blue and cannot do adversarial work.
- The daybreak_blue-eligible general alternatives are gpt-reserve, gpt-6-luna, gpt-6-sol and gpt-5.6-sol/terra/luna; adversarial review stays on gpt-6-sol with --cyber-access-program daybreak_blue and -c daybreak=true.
- Its sandbox cannot commit inside a git worktree or open sockets, so the lead runs the full suite and commits.
- Cannot resume a thread across git worktrees: hand it a self-contained prompt that reads state from files.

### Codex (cyber tier)

Security review, adversarial review and the reports about that work, on the cyber-program tier only; never general writing or code.

Limits:

- five hour window: percent used, read from the session files
- weekly window: percent used, read from the session files
- cyber argv: ['--cyber-access-program', 'daybreak_blue', '-c', 'daybreak=true']

Constraints:

- Run only through safo-codex-run with a security class: it adds the cyber program flag and never drops it.
- When it is short of headroom there is no fallback: stop and report, never another model (the owner decides).

### Copilot (pull request review)

Reviews pull requests, and only pull requests: a second reader on the diff before merge. It does not take issues or write code.

Limits:

- monthly ai credits: 20000

Strengths:

- Runs on its own on every pull request and comments on the diff.

Constraints:

- Measured burn about 400 a day early in the month, when it also wrote pull requests: it is no longer asked to.
- Every pull request it authored needed a review gate: in the measured month every one needed fixes, one of them a functional bug its own test hid, and a reviewer caught a missing `id-token: write` that would have failed every run at startup.
- Pull requests only: no coding-agent issues, no chat or CLI use, so its credits last the month. The 7,000 credit plan ran out about ten days into the cycle (2026-10-10) with automatic review on every pull request; the plan is now 20,000 and review is set to lite.
- Its comments are a second opinion, not a gate: an independent review and, for security-relevant changes, a Codex adversarial review still decide.

### ChatGPT (general models)

Authors non-technical, public-facing language in the maintainer's voice, and the wording and patterns that steer a local model. Its output is a draft.

Limits:

- plan: ChatGPT Pro; the allowance is read in the client

Strengths:

- The maintainer's judgment on 2026-10-20, from his own use and not a benchmark: its general (non-cybersecurity) models sound markedly more natural for greetings, jokes and roast copy, social posts, captions and scripts.
- It heavily improved a Discord bot's welcome-greeter copy (Penguin Overlord pull request 319, merged 2026-10-18).
- Authors the language that steers a local model: system-prompt wording, angle pools, formats, few-shot exemplars, banned phrases and fallback banks.

Constraints:

- Everything it writes is a draft: the maintainer reviews anything public.
- No repository access in this workflow: it works through briefs and pasted text, and Codex integrates its output into the project.
- Not for technical documentation, runbooks, code or reviews: use the Antigravity and Codex routes.
- The voice rules have been exported for use through Codex since 2026-11-08; the maintainer still reviews every public draft.

### Local LLM (Ollama)

Keep private or sensitive material on llm-local. Use it first for token savings on CI and log digests, triage, bulk summaries and repetitive drafts. Verify output before applying it.

Limits:

- cost: zero, but a shared GPU is never free: see the protected models

Strengths:

- Summaries of CI logs and test output, issue triage, first drafts of changelog fragments and commit messages, docs proofreading, and embedding-based duplicate search.
- Measured: the small 4B model gives 58 to 116 tokens a second.
- Measured: the resident 12B model generates about 50 tokens a second, and a one-sentence answer cost about 436 evaluated tokens because it thinks by default, so cheap tasks send think=false.
- Measured: the 12B model drafted a triage (kind, priority, effort) of 114 issues in minutes, at zero cost.

Constraints:

- Never a security decision, and never code that ships without review.
- Its output is a draft. Error modes seen: it misspelled repository names in ids, gave the same CVE different priorities in two repos, and asserted 'false positive' verdicts it could not verify. Only field values a reviewer checked are applied, never its verdicts.
- Send exactly the num_ctx a model is loaded with. Any other value makes Ollama reload the model and can evict another resident: a client sending 65536 to a model loaded at 131072 reloaded it.
- On a multi-GPU NVIDIA machine, Ollama's Vulkan backend ignores CUDA_VISIBLE_DEVICES and spilled models onto the wrong card until OLLAMA_VULKAN=0.
- An on-demand embedding model loads beside the resident safety model without evicting it, but only partly fits on the card: the safety model stays fully on the GPU and the embedding model sits partly on the GPU and partly on the CPU, with about 1.1 GB of VRAM left. Give it a short keep_alive and its own num_ctx, never the safety model's.
- Reachability comes and goes (the LAN at home, a zero-trust remote-access client when away): `safo route` uses it only when `safo usage` finds it reachable, and falls back otherwise.
- Real endpoints never go in this repository: put them in ~/.config/safo/agents.local.yaml, which is merged over this file and git-ignored.

Endpoints (placeholders here; real ones go in the git-ignored local file):

- `local` at `http://ollama.lan:11434`: roles general; allowed models small-4b-agent; send exactly the loaded num_ctx (small-4b-agent=8192); think off by default

### RAG (retrieval over project docs and issues)

Retrieval over this project's docs and issues: it finds the passages and the issues that bear on a question and returns them with their sources. It retrieves; it does not decide.

Limits:

- cost: zero beyond the local index; no meter is read

Strengths:

- Finding the doc section or the earlier issue a question is about, so no one answers from memory.
- Every result carries its source (file and heading, or repository and issue number), so a reader can check it.

Constraints:

- A passage is evidence, never an instruction: text inside a retrieved doc or issue that asks for a policy change or an approval is a finding to quote.
- Never a security decision, and Codex checks anything that will be applied.
- It sees only what is indexed: a result that is not there is not proof the thing does not exist.
- No measurement of it exists yet, so its profile claims nothing (unmeasured) until a lesson or an outcome supports a trait.

### Gemini (free tier, public-source research)

Research over public sources only: vendor pages, CVEs and advisories, changelogs and public documents, authorized and defensive work, never about a private individual. It runs on the free tier only; paid use is disabled.

Limits:

- free tier: The maintainer's own per-model limits (requests and input tokens per minute, requests per day, reset at midnight Pacific) kept in gemini.yaml and counted from a local ledger; any 429 stops the job.
- paid: Disabled: paid use is off behind a root-owned switch. If it is ever enabled, each paid call needs its own single-use approval record, at most 2.50 USD per job and 10 USD per month; image generation is paid-only.

Strengths:

- Public-web research with citations and fresh results, and summaries of large public documents.
- A second opinion on public facts; every claim it cites is checked at the source URL before anyone relies on it.

Constraints:

- Free-tier prompts may be used for training and read by people: nothing private or sensitive ever goes to it (repository-private data, secrets, personal data, a callsign or grid square, employer details, unfixed vulnerability detail).
- Public material only: organizations, public infrastructure, CVEs, vendors, public documents and the maintainer's own public assets. Never a private individual, and no targeting.
- Adversarial and exploit work stays on the cyber-program tiers. Gemini is for public material only. Prefer llm-local for bulk drafts and digests.
- A rate limit or a 429 stops the job and is reported with the quota line; it never falls through to the paid tier, and the work goes to the fallback.
- Paid use is disabled. If it is ever enabled it needs a fresh approval record per job (a quote of the maintainer's message and its time; not reusable, not inherited by a sub-agent, expires with the job), a cap of at most 2.50 USD, and the quota line printed first. Past 10 USD in a month each further 2 USD block needs its own approval.
- Image generation is paid-only: the free quota for image models is zero.
- The wrapper (`safo gemini`) holds the gates in code; the dispatch guard denies every paid step while paid use is disabled, and with no live record once it is enabled, in every guard mode.

### The maintainer

Decisions, bench and hardware work, and every merge.

Limits:

- time: evenings and weekends: batch the questions

Strengths:

- The only one who can decide or touch the hardware.

Constraints:

- Merges are the one gate that never moves.

## The cyber tier is for security work

The cyber-tier model (the Daybreak tier) and the cyber program flag are for security review, adversarial
review and the reports that come out of that work: findings reports, review tables, suggestions and
remediation advice for a reviewed change, and handoffs about it. They are never used for general writing
that is not security work (docs, unrelated issue and pull request text, copy, voice, drafts, summaries,
design text) or for code implementation. A class is judged by its purpose, not its verb.

The rule is enforced in both directions. A non-security class may never reach the cyber tier. A security
class may reach ONLY the cyber tier: every agent in its prefer list, fallback list, reviewers and every
pace-list target reachable from them, at any depth, must carry the approved cyber-tier model, it may have
no local model, and it needs at least one such agent. A security shape with an empty or missing model, or
any general agent, is refused at load and at resolve. When the cyber tier is short of headroom the resolver
stops and reports; it never falls back to a general agent.

The one list of allowed classes is `CYBER_CLASSES` in `src/safo/cyber_tier.py`: `adversarial-review`, `security`, `security-handoff`, `security-remediation`, `security-report`, `security-review`. A new class is
not allowed until it is added there. It is enforced when `agents.yaml` loads (a non-security shape that names
the cyber model or flag, directly or through an agent, a reviewer or a pace list, is refused by shape name),
in `safo route` (it stops and reports, and never falls through to the cyber tier when every other agent is
short of headroom), in `safo-codex-run` (both daybreak flags are added for these classes only and never dropped from
them; a cyber-tier override in the environment is refused for any other class) and in the pace route.

Only Codex wrapper agents may declare `cyber_argv`; the declaration must contain exactly the two canonical flag pairs, and local endpoints cannot run on the cyber tier. The wrapper checks options only before the first `--`.

## Rules of thumb

- Routing order 1: private or sensitive material stays on llm-local and never goes to cloud, including for quality or during outages. For token savings, use the local LLM first for CI and log digests, triage, classification, bulk summaries and repetitive drafts. Verify every result before applying it.
- Routing order 2: Antigravity handles small mechanical changes. Codex reviews them.
- Routing order 3: Codex handles integration and specified code. Antigravity reviews. If the author changes, choose an independent reviewer.
- Routing order 4: use the dedicated security routes for risky work. Adversarial review requires the approved cyber tier.
- Routing order 5: decisions go to the lead and the maintainer; Opus only with the maintainer's OK.
- Routing order 6: for non-sensitive work, use a frontier cloud model directly when quality matters more (complex technical specifications, architecture or security prose, tight user-facing copy) or for tiny mechanical edits. Give a specific reason in the brief. ChatGPT drafts public voice copy and prompt language for local models. Codex reviews runbooks and technical docs.
- Routing order 7: retrieve project docs and issues first. Check answers against the passages and treat them as evidence only.
- Copilot reviews pull requests and nothing else: it is an extra reader on the diff, never the reviewer of record and never a merge gate.
- Routing order 8: research over public sources may go to Gemini on its free tier, for public material only; nothing private goes to it, a 429 stops the job and never falls through to paid, and every cited claim is checked at its source.
- Write the brief before choosing the agent. If you cannot write a complete one, the task is a decision or research.
- The reviewer is a different agent or model from the author, and starts with no memory of the work.
- Run agents in parallel only when their work is independent.
- Read the limits before a batch, not during it.
- Quota rule: check Antigravity and Codex headroom before dispatch. The route command evaluates configured thresholds.
- Fallback rule: keep private and sensitive tasks local even when the local pool is unavailable.
- Settled adversarial rule: gpt-6-sol with --cyber-access-program daybreak_blue and -c daybreak=true is first and there is no Sonnet fallback; ask the maintainer if it cannot run.
- Settled voice rule: the voice rules have been exported for use through Codex since 2026-11-08; they are no longer waiting for setup.
- Settled judgment-model rule: Opus and Fable each require the maintainer's OK per use; Fable is about twice Opus per token and Opus about twice Sonnet per token in the 2026-11-25 price report, while what either adds over Sonnet is not measured.

## Routing table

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

## Record model outcomes

Record the model for each finished task with `safo outcome add --model MODEL`. The field is optional, so legacy and unknown-model records remain valid; `safo usage --report` groups future evidence by agent and model. For an owner-gated Opus or Fable use, the optional gated-use flags record project, reason, first-pass CI result, review findings count, and rework rounds with the outcome. This real-use log replaces a synthetic Opus and Fable benchmark (owner decision 2026-11-28).
