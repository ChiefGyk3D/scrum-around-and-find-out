# Local LLM

A local model costs nothing per call, so it is the cheapest agent in the mix. `safo local run`, the reachability probe and
the dispatch guard are built; this page is the reasoning behind them and the failure modes that shaped them. The
measurements were taken on one home Ollama server with two GPUs on 2026-10-07 and are the maintainer's, not general
results. The commands are in [Usage](usage.md), the rules in [Routing](routing.md), the `data_class` and endpoint
configuration layers in [Configuration](configuration.md), and the planned multi-node (`#1206`) and Qwen4 35B (`#1290`)
work in [Roadmap](roadmap.md).

The Claude Code plugin for Ollama is covered on [Claude Code plugins](plugins.md).

## Why have one

On 2026-10-07 the maintainer noticed the local server had sat idle all day while paid quotas were burning. The standing
local-first policy (updated 2026-12-18) separates confidentiality from cost savings: private and sensitive material
stays on the local model (`LOCAL_ONLY`, see [Configuration](configuration.md)) -- repository-bound session hooks fail
closed to `LOCAL_ONLY` for `private`, `sensitive`, or unlisted repositories, while headless CLI wrappers
(`safo-codex-run`, `safo-agy-run`, `safo-claude-run`) follow an explicit `--data-class` flag (guarded by secret-shape
and private-term scans plus one-way prompt downgrade to `private`/`sensitive`). Bulk or repetitive text-in/text-out work
(CI and log digests, issue triage, bulk summaries, repetitive drafts) goes to the local model first with an independent
reviewer checking the result. Code, security review, state-changing work, and non-sensitive work where frontier quality
matters more (complex specs, architecture/security prose, tight user-facing copy) or tiny mechanical edits may route
directly to Antigravity or Codex with a concrete `local-llm: n/a - <reason>` line.

## What it is good at

- **Classification and triage drafts.** A 12B model drafted kind, priority and effort for 114 issues in minutes, at no cost.
- **One-line headlines over data that is already grouped correctly.**
- **Skeletons that a paid model then checks against the source.** Summaries and digests of logs or CI output, first drafts
  of commit messages and pull request text, changelog fragments, docs proofreading.
- **Speed on short text.** The small 4B model gave 58 to 116 tokens a second; the 12B model about 50.

## What it is bad at (measured failure modes)

All from 2026-10-07, on the 12B model unless noted.

- **It misfiled facts when summarising structured data.** Given a board list in which two items were Done, it put them
  under "In progress" and "Waiting on the maintainer".
- **It ignored a word limit on long input**, missed the headline feature in a set of release notes and misnamed workflow
  files.
- **Triage verdicts it could not support.** It misspelled repository names inside ids, gave the same CVE different
  priorities in two repositories, and asserted "false positive" verdicts it had no way to verify.
- **Precise technical prose.** An implementer who tried a local draft of a technical report found it too loose and partly
  wrong. (The record does not say which model wrote that draft.)
- **Thinking costs tokens.** A one-sentence answer from the 12B model cost about 436 evaluated tokens because it thinks by
  default. Cheap tasks send `think: false`; on the 4B model the maintainer's own wrapper measured about 15 times fewer
  tokens with thinking off.

## The rule: code groups and counts, the model writes prose

Do the grouping, counting and status in code, and give the model only prose to write over a structure that is already
correct. A model asked to both sort items into statuses and describe them will do the first badly. Concretely: a script
produces the lists ("Done: these two; In progress: these three"), and the model is asked for a sentence about each list,
nothing more. Apply only what a reviewer checked, never the model's verdicts. `safo status --post` follows it (see
[Usage](usage.md)).

A related lesson about briefs: "use the local model for drafts" was skipped as optional. A brief has to name the exact step
that goes through it, such as "draft the pull request body locally and keep the draft". The guard in [safo hooks](hooks.md)
checks for exactly that.

## Reachability

A home server is not always reachable: it is there on the home network and may not be elsewhere. SAFO handles this without
guessing:

- `safo usage` probes each Ollama endpoint **read-only** with `GET /api/tags` and `GET /api/ps` with a 3-second timeout. It
  never calls the generate endpoint, so a probe can never load a model.
- `safo route` uses the local agent only when the probe finds it reachable, and falls back to a named Claude model
  otherwise.
- If the endpoint disappears mid-request, `safo local run` names the fallback and exits 1.
- If the endpoint answers with a different model than routing chose (or names none), `safo local run` drops the answer,
  writes no outcome and exits 3. The reported name is untrusted data and is escaped and length-capped when shown.
- Endpoints come from configuration, never from the repository. The shipped example uses a placeholder host; real endpoints
  live in a local, git-ignored override file. The privacy check fails on carrier-grade (VPN) addresses and on remote-access
  product names; see [Privacy check](privacy.md).

## Using llama.cpp and llama-swap

Keep the existing `ollama` agent and select the protocol on each endpoint. Omitting `backend` retains Ollama.
This example replaces the endpoint list in the private `agents.local.yaml` override. Keep only the servers
you run and include any existing endpoints you still need. Use the exact model aliases advertised by each server.
Replace `<loopback>` with a numeric loopback address in each example. Use the server root URL without `/v1`.

```yaml
agents:
  ollama:
    endpoints:
      - id: direct
        backend: llama-cpp
        url: http://<loopback>:8081
        roles: [general]
        models: [small-4b-agent]
        num_ctx_max: 8192
        loaded_num_ctx: {small-4b-agent: 8192}
      - id: swap
        backend: llama-swap
        url: http://<loopback>:8080
        roles: [general]
        models: [small-4b-agent]
        num_ctx_max: 8192
        loaded_num_ctx: {small-4b-agent: 8192}
        chat_template_kwargs: {enable_thinking: false}
        timeout_seconds: 300
        unload_path: /unload
```

SAFO probes `GET /health` and `GET /v1/models`, plus `GET /running` on llama-swap, within one three-second
deadline. Generation uses `POST /v1/chat/completions`. A failed probe can route to another eligible endpoint.
SAFO does not resend a submitted prompt on failure. Keep inference and management listeners on loopback where
possible. Use a dedicated swap instance because loading a model can evict another. SAFO rejects swap endpoints
with protected models or production sharing. Only Ollama supports `on_demand_models` and `keep_alive`.

For either llama backend, choose the boolean template key your model understands, `enable_thinking` (default
false) or `thinking`. Set `chat_template_kwargs: {}` to omit template flags. An explicit `think` overrides the
template default. The effective default must match the agent profile. Only set `reasoning_effort` if the server
supports it. SAFO accepts `none`, `low`, `medium` or `high` and omits the field by default. If thinking is
enabled, SAFO omits a configured `none` to avoid conflicting instructions.

Both running and cold models need a live `context_length` or a verified per-model size in `loaded_num_ctx`.
SAFO skips models with an unknown window even when you supply `--num-ctx`.
Set `timeout_seconds` to 1 through 3600 whole seconds for generation and unload. An explicit `--timeout`
takes precedence and must be positive and at most 3600 seconds.

### Server templates

These examples use a single slot. Choose a local GGUF file and check your build's options and API support.
The direct server uses these launch arguments.

```text
llama-server --host <loopback> --port 8081 --model /models/model.gguf --alias small-4b-agent --ctx-size 8192 --parallel 1
```

For automatic loading, put this model entry in the swap configuration. Keep the literal `${PORT}` for
llama-swap to fill in. Bind the proxy itself to loopback with `-listen <loopback>:8080`.

```yaml
models:
  small-4b-agent:
    cmd: >
      llama-server --host <loopback> --port ${PORT}
      --model /models/model.gguf --alias small-4b-agent
      --ctx-size 8192 --parallel 1
```

Check the installed swap version's management API before enabling unload. Preview a single model with
`safo --dry-run local unload --endpoint swap --model small-4b-agent`. Without `--dry-run`, SAFO sends an
empty POST to `/api/models/unload/<model>`. A failed request never falls back to global unload.

**Omitting `--model` unloads all models on the swap instance.** SAFO sends an empty POST to
`/unload` by default. Only HTTP 405 on global unload triggers a retry with GET under the same deadline.
Override `unload_path` only for a compatible route on that instance. A path starts
with a slash and contains only slash-separated letters, digits, underscores and hyphens (256 characters total).
Preview with `safo --dry-run local unload --endpoint swap`. Ollama requires a model name.
SAFO refuses manual unload on direct llama.cpp servers.

### Sizing context and memory

Set `num_ctx_max` to the usable context per slot. Pin each model's verified per-slot size in `loaded_num_ctx`
when the server may omit its context length.
The llama server sets the actual window at launch. Validate it at the intended concurrency and leave room
for the chat template, reply and inference buffers. Start with one slot and a modest window, then measure
peak memory and latency on representative prompts before increasing either concurrency or context.

- Longer contexts grow the key/value (KV) cache. If memory is tight, try `--cache-type-k q8_0 --cache-type-v q8_0`
  on a compatible build. Compare memory, speed and answer quality against the default precision before adopting it.
- For mixture-of-experts (MoE) models, `--n-cpu-moe N` keeps expert weights for the first N layers in system
  RAM. `--cpu-moe` keeps all experts there. This frees device memory but can slow generation and increase
  system memory pressure. Leave RAM for other services, check for paging and measure both cold and warm calls.

## The Ollama dispatch guard

The dangerous failure is not a wrong answer but eviction. A GPU shared with other services keeps its models resident, and
Ollama loads a new model when a request names a different model **or the same model with a different context size**, which
can push a resident out of memory. The guard exists so a convenience call can never take down a production service.

- **Allow-list.** An endpoint lists the only models SAFO may ask for.
- **Exact context.** SAFO sends exactly the `num_ctx` a resident model is loaded with. Measured: a client that sent 65536 to
  a model loaded at 131072 made Ollama reload it, and any other value, smaller included, does the same. An earlier rule of
  "8192 or less" was wrong for that reason.
- **Protected models** must never be evicted, and a safety (guard) model used by a production bot is protected and is never
  routed to. The loader refuses a configuration where an allowed model is neither protected nor declared on demand, and
  refuses a URL with credentials in it.
- **On-demand models** such as an embedding model load with a short `keep_alive` and their own context. Measured: an
  embedding model loaded beside the resident safety model without evicting it, sitting partly on the GPU and partly on the
  CPU.
- **Prefer an endpoint that is not shared with production.**
- **Multi-GPU NVIDIA hosts:** Ollama's Vulkan backend ignored `CUDA_VISIBLE_DEVICES` and spilled models onto the wrong card
  until `OLLAMA_VULKAN=0` was set. Check `/api/ps` on each instance to see where models actually live.

## The `llm-local` wrapper

### Prompt truncation guard

Every SAFO path that sends third-party text to a local model frames it as data under a fresh random delimiter and repeats
the instructions after the data. Before sending, SAFO estimates tokens as one per UTF-8 byte (an upper bound
for any tokeniser, so a passing prompt cannot be truncated, at the cost of a smaller usable prompt), and reserves 1,024 tokens for the reply. A prompt that does not fit is refused with exit 2 and is never sent.
The native Ollama paths guard against the smaller of the model's `context_length` from `GET /api/ps` (when the server
supplies it) and the `num_ctx` they send, so a larger live window never lets through a prompt the call cannot hold.
`safo-eval` records an over-window fixture as a failed run instead of aborting the run. A model with no known measurement uses the smallest configured context, 8,192 tokens, so an
unknown window fails closed rather than assuming a larger one. The `num_ctx` sent to Ollama remains the exact configured
loaded value because changing it can reload and evict a resident model.

For drafts and digests, `safo-draft` checks the [selected model](local-draft.md#model-selection) against the
smallest positive `loaded_num_ctx` across every endpoint that allows that model under an `ollama` agent in the
trusted, merged `agents.yaml` and `agents.local.yaml` configuration. Any eligible endpoint that omits a pin, or a
present configuration that fails trust or syntax checks, fails closed to the smallest built-in window (8,192 tokens).
When no configuration files exist or no endpoint lists the model, `configured_loaded_context` uses the model's built-in
window or 8,192 tokens for an unknown model.

Wrapper-based workflows use `llm-local`, the maintainer's own wrapper around the Ollama endpoint. It lives in the
maintainer's dotfiles, not in this repository; the details below are what its code and `--help` say, and the
repository reads its log (`safo local report`, `safo spend`, `safo-eval`, `safo-draft`).

- **A task label is required** for a real call (`--task`, at most 64 characters).
  Run it with stdin from `/dev/null`: it hangs on an open stdin, and a piped stdin is appended to the prompt.
- **Attribution fields.** Each log row carries `project`, `caller` and `dispatch`: the flags `--project`, `--caller`
  and `--dispatch`, else `LLM_LOCAL_PROJECT`, `LLM_LOCAL_CALLER` and `LLM_LOCAL_DISPATCH`; for `project` only, else
  the git repository of the current directory (`owner/name` from its origin remote, or the folder name), else
  `none`. A value is 1 to 80 characters of letters, digits, dot, dash, underscore and slash; anything else is logged as
  `invalid` and the call still runs. `--stats` adds a by-project count. No prompt text, path or host name goes into a
  row.
- **Character and token caps.** A model with `max_input_tokens` or `max_input_chars` in its config table refuses a
  larger prompt before anything is sent; the stricter cap wins. Built in: `qwen3.5:4b` 6000 tokens and 11000
  characters, `gemma4:12b` 115000 characters. The character cap exists because dense log and diff text runs near 1.8
  characters per token, so a token estimate under-counts it. `--force-size` sends it anyway. With no `--model`, a prompt
  over 3500 estimated tokens goes to `gemma4:12b`, else `qwen3.5:4b`.
- **Truncation guard.** If the reply shows the server cut the prompt, the answer is not printed (see exit 3).
  `--no-truncation-guard` (or `LLM_LOCAL_TRUNC_GUARD=0`) turns the judgment off for cached or padded prompts.
- **Exit codes.**

| code | meaning |
| --- | --- |
| 0 | ok |
| 1 | an outcome could not be recorded |
| 2 | usage, config, input or server error |
| 3 | the server truncated the prompt; no answer is printed |
| 4 | the prompt is over the model's input cap; refused before sending |
| 75 | busy: the queue is full, not an outage; retry, or pass `--wait SECONDS` to poll for a slot first |
| 130 | interrupted |

  Failed and busy calls are logged with their exit code and a reason class (`truncated`, `over-cap`, and so on),
  never with the prompt or the answer.
- **Outcome logging.** Each call prints `llm-local: call id ID` on stderr (`--envelope` prints
  `{"call_id", "model", "response"}` as JSON instead of the bare answer). Afterwards record what was done with the
  answer: `llm-local --outcome ID accepted|rewritten|discarded|fact-error`. `safo local report` joins these rows to the
  calls by id; the latest outcome of a call wins. See [Usage](usage.md) and [Local drafts](local-draft.md).

## Retrieval (RAG) on the free endpoint

Retrieval-augmented generation fits the endpoint that is not shared with production: embed a body of text once, find the
passages nearest a question, and have a chat model write from only those passages. It earns its place when an answer has
to trace to a source: documentation, runbooks, a decisions log, a study book, long issue and pull request history.

Measured on one 700-page book (about 1,000 chunks) with a Qwen3 embedding model on the free card and a 12B chat model on
the other:

- Embedding the whole book took minutes. A cited answer took about 5 seconds and a five-question quiz about 20.
- Keyword search (BM-25) fused with the vector ranking finds acronyms that vectors alone miss. Run both.
- **Size the embedder to coexist.** On the 8 GB card that holds the safety model, a 4B embedding model evicted it; the 0.6B
  model loaded beside it and both stayed fully on the GPU (about 1.4 GB plus 5.8 GB). Check `/api/ps` before and after the
  first run, and send the embedder its own small `num_ctx`.
- Code checks, the model writes prose. Citations must point at a passage that was retrieved, quoted evidence must appear
  word for word in the passage, and a second, independent call must pick the same quiz answer before anyone sees the
  question. The first version trusted the model's own answer index and marked two of three questions wrong, with real
  evidence quoted. Ask for the correct answer and the distractors as separate fields and let code build and shuffle the
  choices.
- A copyrighted source is indexed locally and never committed. Index the project's own documents as a separate, labeled
  source so every answer says which one it came from.

A local answer is always a draft. It is logged with zero review rounds and an independent reviewer (Antigravity,
Codex, or Claude depending on the routing shape) checks it before anything lands.
See also [Lessons](lessons.md), [Configuration](configuration.md), and [Roadmap](roadmap.md).
