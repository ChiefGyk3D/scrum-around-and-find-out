# Roadmap

This roadmap tracks what SAFO has shipped on `main`, what is actively in progress, and what is planned across
Waves 1 through 3, alongside sister-project parity with the portable edition
([Strategic-Herding-of-IT-Tasks](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks), SHIT).

Checked `main` at `4b2e5134` on December 31, 2026. For a per-component inventory of shipped code, see the
status table in `README.md` (`docs/status.yml`). For DLP and configuration details, see
[Configuration](configuration.md). For historical SAFO-to-SHIT port decisions, see [Port ledger](port-ledger.md).

## Architectural design constraints (all waves)

Every roadmap item follows the CIA triad ([Design principles](design-principles.md)) and four standing constraints:

1. **Zero laptop-GPU assumption:** every security, policy, and workflow baseline runs deterministically in pure
   code on a lightweight workstation (regex, AST, schema, DLP, hash-chain, SQLite FTS5, static analysis, policy
   evaluation). No feature may require running heavy models on a laptop.
2. **Configurable multi-node capability chains:** optional model-backed capabilities (`draft`, `digest`, `eval`,
   `injection_classifier`, `alignment_check`, `embedding`, `soc_triage`) bind to operator-configured ordered
   endpoint lists, never hardcoded hosts or models.
3. **Explicit 6-state availability and `on_unavailable` policy:** every capability distinguishes `disabled`,
   `unconfigured`, `ready`, `busy` (exit 75), `unavailable`, and `unknown`, and executes an explicit configured
   `on_unavailable` action (`degrade_to_deterministic` with a visible audit tag, opt-in `fail_closed`, or
   `prompt_owner`). Private and sensitive material never silently falls back to cloud.
4. **Inspect before install:** no third-party tool, plugin, skill, MCP server, or container image is enabled or
   executed until audited and pinned at a verified commit or release in
   [ChiefGyk3D/ai-hardening](https://github.com/ChiefGyk3D/ai-hardening), with a 7-day release cooldown.

## Shipped (merged on `main`)

SAFO is at release `v0.2.0` with substantial security, multi-client, and isolation work already merged on `main`.

Recent additions:

- **Task routing**: complexity scoring from T0 to T3, lead advisory, and third-party usage caps (#1360); ordinary overflow lists OpenAI Codex, leased Kimi, and third-party Sonnet while security review stays on Daybreak. See [Dispatch](dispatch.md).
- **Paid overflow and approvals**: task leases support YubiKey 5.7 and 5.8 (#1359), and each Kimi attempt consumes a call and an estimated cost from the lease (#1358). See [Task leases](approval-broker.md#task-leases) and [Kimi overflow](kimi-overflow.md).
- **Worker setup**: `safo doctor` checks hook binaries and Git credential helpers (#1190), `safo worktree add` reserves a `0700` directory (#1191), and each machine can set its own heavy test offload mode (#1356). See [Worktrees](worktree.md) and [Heavy-work offload](heavy-offload.md).
- **Policy and diagnostics**: three-axis DLP policy and repository classification drift checks (#1291), installed hook tests with `safo doctor --hooks-e2e` (#1310), tool checks (#1311), and local observability (#1307). See [Configuration](configuration.md), [Hook tests](hooks-e2e.md), [Tools](tools.md), and [Observability](observability.md).

| Area | Shipped capabilities on `main` | Reference |
| --- | --- | --- |
| **Board as code & Action** | `board.yaml` schema, `validate`, `bootstrap`, `audit`, `reconcile`, `sync`, `status --post`, `kind`, `cards`, `card`, `ratebudget`/`ghw`, `protection --all`, hash-pinned GitHub Action (`action.yml`) | [The board](board.md), [The Action](action.md) |
| **Multi-client hooks & guards** | `safo-guard` (explicit model, approval gate, local-first + `LOCAL_ONLY` `data_class` boundary, no hidden work, lead-never-waits, provider spend and material rules), `safo-agy-hook` fail-closed Antigravity CLI shim + envelope adapter + swarm/`run_workflow` mapping + SessionStart repo binding (`#1103`, `#1184`, `#1185`, `#1294`), `safo-pool-guard`, `safo-pace-guard`, `safo-rmguard`, `safo-detachguard`, `safo-merge-hint`, `safo-idle-check`, `safo-clone-guard` (`git-bouncer` v1.1.2, `#736`), owner-signed `safo exempt` (`#1084`) | [safo hooks](hooks.md), [safo-agy-hook](antigravity-hooks.md), [Configuration](configuration.md) |
| **Multi-pool routing & worker runners** | `safo route`, `safo-pace` + multi-pool provider-qualified usage meters (`#1105`, `#1153`, `#1270`), `safo-codex-run` (with strict Daybreak cyber-tier isolation), `safo-agy-run` (`#1073`), legacy `safo-claude-run` (`#1102`), `safo dispatch-check`, `safo write-surface` (`#1104`), `safo-review-gate` (`#1223`), multi-framework review Stages 1 and 2 (`#1164`, `#1303`) | [Routing](routing.md), [Multi-pool pace](multipool-pace.md), [safo-review-gate](review-gate.md) |
| **Hardware-key approvals & system policy** | Single-use SSH/FIDO2 hardware-key approval (`#913`), hardware-key setup, doctor, and key-management commands, `safo-askpass`, `safo-key-ux` YubiKey 5.8 CTAP 2.3 UX (`#1133`), root-owned `/etc/safo` `safo-system-policy` (`#1150`), approval broker refusal-only skeleton (`#996`) | [Key approval](key-approval.md), [Key approval UX](key-approval-ux.md), [System policy](system-policy.md) |
| **Local LLM, evals & memory** | `safo local run`, Ollama + pluggable `llama.cpp` and `llama-swap` backends (`#1276`), exact `loaded_num_ctx` eviction guard, `safo-draft`, `safo-eval` deterministic code scorers, `safo-eval-canary`, `safo-mem` trust-zone SQLite/FTS5 memory (`#1131`), `safo-audit-chain` SHA-256 ledger (`#1152`), `safo-brief-scan`, `safo-instruction-scan`, untrusted-data canaries (`#662`) | [Local LLM](local-llm.md), [Local evaluation](local-eval.md), [Local memory](mem.md), [Audit chain](audit-chain.md) |
| **Isolation & remote offload** | `safo-mcp-wrap` offline MCP process confinement (`#1151`), Tier-2 rootless Podman Stages 1, 2A (OWASP Threat Dragon v2 threat model), 2B (digest-pinned Containerfile), and 2C-1 (host UDS egress broker with `SO_PEERCRED`) (`#1132`, `#1227`, `#1231`, `#1232`), `safo-suite` remote runner offload (`#851`, `#1226`, `#1246`), `safo kvm-stage` and `safo agy-sync` (`#1285`), SubQ public-only overflow (`#1179`), context-rot monitor (`#1175`) | [Podman isolation](podman-isolation.md), [Podman Stage 2 architecture](podman-stage2-architecture.md), [Heavy-work offload](heavy-offload.md) |

## Future work

Phase P2 (v1.1+) tracks optional interactive Pi support and a governed headless/RPC worker
([#1370](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1370)). Neither is an active dispatch route.

## Work in progress as of December 28, 2026

| Track | Scope | SAFO Issue(s) | SHIT Parity |
| --- | --- | --- | --- |
| **Qwen4 35B local LLM evaluation** | Evaluate Qwen4 35B quantization, context sizing, quality, and concurrent multi-agent prefix-caching (`llama-swap` vs SGLang RadixAttention vs vLLM APC) against `gemma4:12b` | [#1290](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1290) | [SHIT #424](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/424) |
| **Tier-2 Podman Stage 2C-2 / 2D runner wiring** | Finish egress broker wiring, `--backend podman` integration in `safo-codex-run` / `safo-agy-run` / `safo-claude-run`, `/etc/safo/worker-policy.json` precedence, and worktree `.git` isolation | [#1236](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1236) (epic [#1132](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1132)) | [SHIT #408](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/408) |
| **Guard friction & cutover stabilization** | CI code-span parser fix (`#1297`), image-generator / brand-asset `local-llm: n/a` classification, `exemptions.py` temp-dir narrowing, public-repo read-only subagent classification (`#1298`), `safo-pool-guard` quoted heredoc stripping and `DEFAULT_SEARCH_TYPES` (`self`, `research`) (`#1299`), `safo-review-gate` Daybreak `\| None \|` tolerance (`#1266`), `safo hooks status` Antigravity detection, `safo-clone-guard` in `agyhook.py`, and `safo doctor` Antigravity path fixes (`#1300`) | [#1297](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1297), [#1298](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1298), [#1299](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1299), [#1300](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1300), [#1266](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1266) | [SHIT #426](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/426), [SHIT #427](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/427), [SHIT #428](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/428), [SHIT #429](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/429) |
| **Docs, wiki & roadmap refresh** | Author `docs/configuration.md` and `docs/roadmap.md`, refresh `docs/status.yml`, `README.md`, `docs/home.md`, `docs/_sidebar.md`, `docs/local-llm.md`, and `docs/hooks.md`, and verify `scripts/gen_wiki.py` mirror cleanliness | [#1200](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1200), [#1292](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1292) | [SHIT #423](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/423), [SHIT #391](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/391) |

## December 28, 2026 planning snapshot

The tables below preserve the original scope and cross-project issue links. Several tracks already have code on
`main`, including the merge queue and revert proof (#1304), swarm budgets (#1305) and evaluation tools (#1306).
Use the shipped section above and the README status table to check availability.

The three waves come from the ecosystem gap analysis and harness tool-version
audit, anchored by existing epics (`#654`, `#1100`, `#1132`, `#1280`, `#1290`, `#1291`) and two new cross-repo
ecosystem epics:

- **Observability, Closed-Loop Evals & Automated Red-Teaming:**
  [SAFO #1302](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1302) /
  [SHIT #430](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/430)
- **MCP Protocol Security & Declarative Policy-as-Code:**
  [SAFO #1301](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1301) /
  [SHIT #431](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/431)

### Wave 1: Finish security foundations, DLP granularity & local-first observability

High-ROI capabilities requiring zero external SaaS or new infrastructure:

| Item | Capability | SAFO Issue(s) | SHIT Parity |
| --- | --- | --- | --- |
| **3-axis decoupled DLP & drift checks** | Merged on `main`. The policy engine covers provider allowlists, rule strictness and path overrides. `safo doctor` checks classification drift (see [Configuration](configuration.md)) | [#1291](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1291) | [SHIT #425](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/425), [SHIT #111](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/111) |
| **Multi-node local LLM routing** | Configurable multi-node endpoint chains and capability routing across dedicated inference servers without hardcoded hosts or laptop-GPU assumptions | [#1206](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1206) | Configurable multi-endpoint support in `config.toml` |
| **Antigravity telemetry & spend attribution** | Ingest Antigravity Gemini and 3P Sonnet transcripts into `safo spend`, attributing tokens, cache-read share, wall-clock time, and review rework per issue and per PR | [#1280](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1280)-[#1284](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1284) | [SHIT #420](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/420), [SHIT #421](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/421) |
| **Live installed-hook E2E self-test (Gap 30)** | Merged on `main`. `safo doctor --hooks-e2e` runs synthetic events through installed hook binaries on request. | [#1310](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1310) | [SHIT #442](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/442) |
| **Unified startup tool-version & post-cooldown advisory (Gap 5)** | Approved-version allowlists + `ai-hardening` pins, out-of-band `safo tools check` (7-day default cooldown cache, `0600`), offline non-blocking launch/SessionStart notices, `safo tools verify <tool>`, API/model-registry freshness checks, and `safo registry verify` | [#1311](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1311) | [SHIT #435](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/435) |
| **OWASP Agentic Top 10 & runtime safety nets (Gaps 1, 3)** | Add `OWASP_AGENTIC` (`ASI01`-`ASI10`) to `frameworks.py` Stage 2 in `safo-review-gate`, wire `denialbreaker.py` (`#1022`) into live hooks (soak then enforce), and wire `approvalbroker` (`#996`) into gated paths | [#1303](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1303) ([#1022](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1022), [#996](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/996)) | [SHIT #432](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/432) |
| **Local trace trees, SQL analytics, anomaly digests & eval diffs (Gaps 10, 13-15, 23)** | `safo trace` hierarchical execution trees, windowed `safo hooks status --since`, read-only SQLite `safo query` over JSONL ledgers, deterministic `safo digest --anomalies`, `safo-eval diff` side-by-side snapshots (powering `#1290`), and uniform `--json` CLI contracts | [#1307](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1307) (epic [#1302](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1302)) | [SHIT #439](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/439) (epic [SHIT #430](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/430)) |
| **Automated revert-proof & sequential multi-PR merge queue (Gaps 25-26)** | Deterministic `safo revert-proof` test verification in throwaway worktree copies and owner-approval-preserving sequential rebase/merge orchestration (`safo merge-queue`) | [#1304](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1304) | [SHIT #433](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/433) |
| **Swarm budgets, stdout DLP scrubbing & shared read index (Gaps 27-29)** | Per-task/swarm `[budgets]` circuit breakers (`ASI08`/`ASI10`), real-time worker stdout/artifact DLP redaction, and per-swarm read-only shared context index | [#1305](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1305) | [SHIT #434](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/434) |
| **Hardware security key firmware duality & rotation** | Support YubiKey 5.8 alongside pre-5.8 active/cold backup keys with capability detection and safe primary-plus-backup rotation without locking out older backup keys | [#1309](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1309) | [SHIT #436](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/436) |

### Wave 2: Closed-loop evals, MCP protocol hardening & structural prompt-injection defense

| Item | Capability | SAFO Issue(s) | SHIT Parity |
| --- | --- | --- | --- |
| **MCP protocol security, structural taint isolation & local defense rails (Gaps 2, 4, 31-35, 47-48)** | Inline MCP JSON-RPC tool-schema hash pinning and response quarantine; Option A unified untrusted-text pipeline and `Safe Outputs` read-only taint separation ([Untrusted model paths](untrusted-model-paths.md)); optional local sub-20ms `D4` (`#661`) injection classifier; scope/goal alignment checks; pre-commit `CodeShield` static analysis (`ruff --select S`/Bandit/Semgrep); Retrieval Rails with reversible entity pseudonymization; universal invisible-Unicode/bidi scrubbing; Playwright/browser DOM injection quarantine; per-role file-glob write confinement | [#1308](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1308) (epic [#1301](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1301), [#661](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/661)) | [SHIT #437](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/437) (epic [SHIT #431](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/431)) |
| **Closed-loop evals, trajectory scoring, red-teaming & review compression (Gaps 16-20, 41-42, 45)** | Step-level trajectory scoring; CI/GYST PR smoke eval + anonymized `guard-capture` replay gate; `safo-eval promote` failure-to-fixture workflow; interactive `safo-eval review` failure-taxonomy queue; automated adversarial red-teaming corpus (`D6`, `#663`, OWASP LLM + Agentic `ASI01`-`ASI10`); semantic `safo diff-pack` compression; cross-round finding deduplication in `safo-review-gate`; strict typed handoff envelopes with bounded validation retries | [#1306](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1306) (epic [#1302](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1302), [#663](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/663)) | [SHIT #440](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/440) (epic [SHIT #430](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/430)) |

### Wave 3: Declarative Policy-as-Code, durable execution & optional self-hosted control plane

| Item | Capability | SAFO Issue(s) | SHIT Parity |
| --- | --- | --- | --- |
| **Declarative Policy-as-Code, workload identity & Agent2Agent/ACP protocols (Gaps 6, 8, 36-38)** | Consolidate scattered hooks behind one typed, testable, default-deny policy engine (pure-Python core + optional Cedar/OPA PDP sidecar); per-run short-lived workload credentials closing [SAFO Threat Model](safo-threat-model.md) risk `S03`; machine-readable capability manifests (Agent Cards); explicit `AUTH_REQUIRED` / `INPUT_REQUIRED` pause-and-resume states; caller-bound broker task/receipt identity; `ACP` open editor/client adapter | [#1313](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1313) (epic [#1301](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1301)) | [SHIT #438](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/438), [SHIT #338](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/338) |
| **Durable execution, hybrid offline memory, constrained decoding, Tier-3 microVMs & self-hosted OTel/SIEM (Gaps 9, 11, 21-22, 24, 39-40, 43-44, 46, 49)** | Durable SQLite workflow checkpointing across lead swaps (`#1100`); bi-temporal governed memory lifecycle, OKF v0.3 export, and hybrid FTS5 + `sqlite-vec` offline semantic retrieval (`#1085`); grammar-constrained local JSON decoding (`XGrammar`/GBNF) and concurrent swarm prefix-caching benchmarks (`#1290`); Tier-3 hardware-virtualized `libkrun` / Kata / Firecracker OCI microVMs reusing existing Podman worker images (`#1132`) + CoW workspace snapshots + sandboxed batch scripts; opt-in redacted OpenTelemetry GenAI (`gen_ai.*`) export to self-hosted Langfuse/Opik and SIEM/AIDR (`siem-docker-stack`) | [#1312](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1312) ([#1085](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1085), [#1100](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1100), [#1132](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1132)) | [SHIT #441](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/441) |
| **Context-efficiency & dual high-tier security review** | Report size caps (`#528`), prompt-cache prefix stability (`#530`), and opt-in owner-approved dual high-tier security review routing (`#748`) | [#528](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/528), [#530](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/530), [#748](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/748) | Configurable caps & dual-reviewer policy |

### Related cross-repository security & inspection tracks

- **SOC/NOC evaluation (`ChiefGyk3D/siem-docker-stack`):**
  - [siem-docker-stack #307](https://github.com/ChiefGyk3D/siem-docker-stack/issues/307): read-only local-first Wazuh/OpenSearch alert triage spike (`Vigil-SOC/vigil` pattern with untrusted-alert prompt-injection rail).
  - [siem-docker-stack #304](https://github.com/ChiefGyk3D/siem-docker-stack/issues/304): authorized staging DAST in rootless Podman or Tier-3 `libkrun` microVMs (`usestrix/strix`).
  - [siem-docker-stack #305](https://github.com/ChiefGyk3D/siem-docker-stack/issues/305): authorized lab red-team copilot and Penetration Testing Task Tree (`PTT`) pattern (`GreyDGL/PentestGPT`).
  - [siem-docker-stack #306](https://github.com/ChiefGyk3D/siem-docker-stack/issues/306): isolated Proxmox KVM DFIR and reverse-engineering lab workbench.
- **Inspect-before-install supply-chain queue (`ChiefGyk3D/ai-hardening`):**
  - [ai-hardening #43](https://github.com/ChiefGyk3D/ai-hardening/issues/43): `openai/codex` CLI post-cooldown inspection (`v0.179.0` past 7-day cooldown; `v0.180.0` clears cooldown on `2026-12-30`).
  - [ai-hardening #41](https://github.com/ChiefGyk3D/ai-hardening/issues/41): pinned-commit inspection of `Vigil-SOC/vigil`.
  - [ai-hardening #42](https://github.com/ChiefGyk3D/ai-hardening/issues/42): pinned-commit inspection of `usestrix/strix` and `GreyDGL/PentestGPT`.
  - [ai-hardening #44](https://github.com/ChiefGyk3D/ai-hardening/issues/44): RP2350-based security key and PKCS#11 HSM firmware posture evaluation (Pico-HSM / Pico-FIDO, linked to `SAFO#1309`).
  - [ai-hardening #45](https://github.com/ChiefGyk3D/ai-hardening/issues/45): pinned-commit inspection of `RevEng`, `claudecode-re-toolkit`, and clean-room methodology review of `reverse-skill` (explicitly never copying unlicensed third-party files).

## Sister-project parity (portable edition, SHIT)

[Strategic Herding of IT Tasks](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks) is the fully
configurable, zero-dependency enterprise edition. Its P0 Beta gate is 100% complete on `main`.
The following issues track shared work across both projects.

- [SHIT #423](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/423) and
  [SHIT #391](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/391): enterprise-portable docs,
  wiki, and roadmap refresh (mirroring SAFO `#1292` / `#1200`).
- [SHIT #424](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/424): 30B-35B / Qwen4 35B local
  model sizing and benchmark guide (mirroring SAFO `#1290`).
- [SHIT #425](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/425) and
  [SHIT #111](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/111): configurable 3-axis `[dlp]`
  granularity in `config.toml` (mirroring SAFO `#1291`).
- Cross-repo ecosystem epics and Wave 1-3 parity issues:
  [SHIT #430](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/430) (Observability & Evals,
  `#439`, `#440`, `#441`) and
  [SHIT #431](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/431) (MCP Security & Policy,
  `#432`-`#438`, `#442`).

Every ported feature in SHIT exposes all endpoints, models, thresholds, paths, and policy matrices through
configuration with zero personal hardcoding.
