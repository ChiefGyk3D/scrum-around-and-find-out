# Multi-framework review

CIA applies to every change. The reviewer checks what the change could disclose, what it could corrupt, and what it could make unavailable. The path classifier adds the following requirements in order. It matches names case-insensitively across the whole path and takes the union across files.

| Framework | Surfaces |
| --- | --- |
| STRIDE | Trust boundaries, framework and policy code, RBAC, ABAC, ACLs, authentication, cryptography, privilege controls, firewalls, guards, hooks, key UX, approvals, YubiKey, IPC, MCP, containers, APIs, routes, middleware, audit, security policy, exemptions and sandboxes |
| MITRE_ATTACK | All STRIDE and OWASP_CICD surfaces, host execution, subprocesses, environments, containers including Docker and Podman, credentials, secrets, hooks, persistence, GitHub workflows and actions, audit and detection |
| MITRE_ATLAS and OWASP_LLM | AI and agent harnesses, model routers, prompts, briefs, MCP wrappers and servers, memory, agents and skills |
| OWASP_WEB_API | Web and static sites, templates, HTTP, GraphQL, API routes and views, authentication and sessions |
| OWASP_CICD | GitHub Actions, GitLab CI, CircleCI, Azure Pipelines, Jenkins, Bitbucket Pipelines, Buildkite, Travis CI, build and container files, dependency manifests and lockfiles, Dependabot, release and deployment scripts |

Infrastructure as code adds STRIDE, MITRE_ATTACK and OWASP_CICD. The classifier recognizes `.tf`, `.tfvars` and `.hcl` files, paths under `infra/`, `terraform/`, `tofu/`, `k8s/`, `kubernetes/`, `helm/`, `ansible/` or `pulumi/`, and Docker Compose files including `compose.yml` and `compose.yaml`.

Use complete repository-relative paths with forward slashes. Empty inputs, traversal, absolute paths, control characters and oversized inputs fail closed. The report and path list each have a UTF-8 byte limit of `MAX_BYTES` from `src/safo/bounded.py`. Count one separator per path. The optional `enabled` allowlist must include CIA and every framework required by the changed paths. Use distinct known names. Both classification and prompt generation raise `FrameworkError` if any required name is missing. Omit it to enable all frameworks. Names are heuristics. A generic filename can hide a sensitive change, so include additional required frameworks when the diff warrants them.

## Gate integration

Stage 1 of #1164 (PR #1170) provides the path classifier, receipt validator and prompt builder in `src/safo/frameworks.py`. Stage 1 does not enforce coverage at runtime. Stage 2 of #1164 tracks wiring these functions into the `safo-review-gate` runtime hook after the module lands on `main`. The gate should compute requirements from the trusted diff and configuration, inject the prompt block into Daybreak, and validate the returned report against those same requirements. A report cannot choose its own requirements.

Import the three functions below from the `frameworks` module in the `safo` package.

```python
required = required_frameworks(paths, enabled=enabled)
block = format_framework_prompt(paths, enabled=enabled)
# After Daybreak returns the review for this diff
verdict = validate_framework_coverage(report_text, required)
if not verdict:
    raise ValueError("Framework coverage check failed")
```

Stop on classification errors, a missing report, or a failed verdict. The verdict’s `errors` tuple lists the reasons for failure. Check reviewer identity, reviewed revision, and finding disposition separately. The validator checks syntax and presence. The reviewer verifies exclusion reasons and the relevance of each citation.

## Receipt

For a change to `mcp/server.py`, the first prompt line is `FRAMEWORKS: CIA, STRIDE, MITRE_ATTACK, MITRE_ATLAS, OWASP_LLM`. A corresponding report could contain the following table.

```text
FRAMEWORKS_COVERED: CIA, STRIDE, MITRE_ATTACK, MITRE_ATLAS, OWASP_LLM

| Severity | CIA | STRIDE | MITRE_ATTACK | MITRE_ATLAS | OWASP_LLM | Finding |
| --- | --- | --- | --- | --- | --- | --- |
| High | Integrity | Tampering | T1195.002 | AML.T0010 | LLM03 | A compromised model dependency changes tool instructions |
```

Supply exactly one top-level declaration, even for a clean review. The case-sensitive marker `FRAMEWORKS_COVERED:` must start in column 1. The prompt’s `FRAMEWORKS:` marker cannot establish coverage.

Fenced code blocks, blockquotes and inline code spans cannot supply a `FRAMEWORKS_COVERED:` declaration or framework evidence. A blockquote includes only lines marked with `>` after optional indentation. The next unquoted line stands on its own, even without a blank line. Backticks around a severity label alone still trigger finding checks.

Outside fenced code blocks, the validator checks indented list continuations for finding evidence. Four spaces or a tab prevent a fence from opening or closing. Use up to three leading spaces for fences around code examples.

The validator rejects raw HTML tags and comments outside code examples, including in blockquotes and after valid coverage. It rejects Unicode format characters (Cf), nonspacing marks (Mn) and enclosing marks (Me) anywhere in the receipt, including code examples, whether literal or encoded as HTML character references.

By default, `validate_framework_coverage(report_text, required)` rejects waivers. A trusted caller can pass the keyword argument `approved_waivers=("STRIDE",)` after independently verifying the exclusion for this review. Never derive approvals from the report. Approval permits a descriptive `N/A` for that framework in the declaration or an individual finding. Approval alone leaves all evidence requirements in place. A finding-level waiver applies only to its row.

For an approved report-wide exclusion, replace a name in the declaration with `STRIDE N/A: only comments changed` or omit that name and put `STRIDE: N/A: only comments changed` on a separate line. Keep commas and semicolons out of inline reasons. CIA can never be excluded. Duplicate and contradictory declarations fail.

Each Critical, High, Medium or Low finding needs a separate CIA cell containing `Confidentiality`, `Integrity`, `Availability` or `CIA`. Active STRIDE requires a separate cell with Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service or Elevation of Privilege. The corresponding short forms are `STRIDE-S`, `STRIDE-T`, `STRIDE-R`, `STRIDE-I`, `STRIDE-D` and `STRIDE-E`. Use the table above. The validator uses Unicode NFKC normalization for severity detection. It searches every table cell for a severity word, including labels such as `🔴 High` and `[High]`, skipping header and separator rows. Plain lines beginning with a severity after Markdown markers and symbols also trigger checks. Write `High risk: missing` as a table row with evidence. Explicit summaries such as `No Critical or High findings` and `High: 0` are allowed.

Each remaining active framework needs a canonical ID in each finding. Include a technique or control name alongside the ID or describe the finding in the same row. Supply at least two distinct descriptive words of three or more letters each, totaling at least ten letters. Tags, IDs, placeholders and filler like `notes` or `summary` do not count. One shared finding description can explain multiple citations. A waiver for another framework cannot supply that description. With caller approval for MITRE_ATLAS, use a separate cell such as `MITRE_ATLAS N/A: no model interaction` or put `N/A (no model interaction)` in the named column. Every waiver at either level requires ASCII text with at least three descriptive words totaling ten or more letters. Placeholder phrases such as `reason was not provided`, `no reason`, `not applicable`, `TBD` or `deferred` invalidate the entire reason wherever they appear.

The validator checks case-sensitive canonical IDs offline. Each `#` represents one ASCII digit. Reviewers still need to confirm that the technique exists and applies. Either Web or API satisfies OWASP_WEB_API.

| Family | Accepted range |
| --- | --- |
| MITRE ATT&CK | `T####` or `T####.###` |
| MITRE ATLAS | `AML.T####` or `AML.T####.###` |
| OWASP LLM | `LLM01` through `LLM10` |
| OWASP Web | `A01:2021` through `A10:2021` |
| OWASP API | `API1:2023` through `API10:2023` |
| OWASP CI/CD | `CICD-SEC-1` through `CICD-SEC-10` |
