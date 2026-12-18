# Multi-framework review

CIA applies to every change. The reviewer checks what the change could disclose, what it could corrupt, and what it could make unavailable. The path classifier adds the following requirements in order. It matches names case-insensitively across the whole path and takes the union across files.

| Framework | Surfaces |
| --- | --- |
| STRIDE | Trust boundaries, framework and policy code, RBAC, ABAC, ACLs, authentication, cryptography, privilege controls, firewalls, guards, hooks, key UX, approvals, YubiKey, IPC, MCP, containers, APIs, routes, middleware, audit, security policy, exemptions and sandboxes |
| MITRE_ATTACK | All STRIDE and OWASP_CICD surfaces, host execution, subprocesses, environments, containers including Docker and Podman, credentials, secrets, hooks, persistence, GitHub workflows and actions, audit and detection |
| MITRE_ATLAS and OWASP_LLM | AI and agent harnesses, model routers, prompts, briefs, MCP wrappers and servers, memory, agents and skills |
| OWASP_WEB_API | Web and static sites, templates, HTTP, GraphQL, API routes and views, authentication and sessions |
| OWASP_CICD | GitHub Actions, GitLab CI, CircleCI, Azure Pipelines, Jenkins, Bitbucket Pipelines, Buildkite, Travis CI, build and container files, dependency manifests and lockfiles, Dependabot, release and deployment scripts |

Use complete repository-relative paths with forward slashes. Empty inputs, traversal, absolute paths, control characters and oversized inputs fail closed. The report and path list each have a UTF-8 byte limit of `MAX_BYTES` from `src/safo/bounded.py`. Count one separator per path. The optional `enabled` allowlist must contain CIA and distinct known names. Omit it to enable all frameworks. Names are heuristics. A generic filename can hide a sensitive change, so include additional required frameworks when the diff warrants them.

## Gate integration

This checkout provides the library. Wiring it into `safo-review-gate` is pending. The gate should compute requirements from the trusted diff and configuration, inject the prompt block into Daybreak, and validate the returned report against those same requirements. A report cannot choose its own requirements.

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

Supply exactly one top-level declaration. The alias `FRAMEWORKS:` is accepted. Fenced code, indented code and quotes do not establish coverage. A quote continues until a blank line, heading, fence or thematic break. HTML comments and the contents of `blockquote`, `pre`, `code` and `details` blocks cannot supply evidence. A clean review still needs the declaration.

For a verified exclusion, replace a name in the declaration with `STRIDE N/A: only comments changed` or omit that name and put `STRIDE: N/A: only comments changed` on a separate line. Keep commas and semicolons out of inline reasons. CIA can never be excluded. Duplicate and contradictory declarations fail.

Each Critical, High, Medium or Low finding needs a separate CIA cell containing `Confidentiality`, `Integrity`, `Availability` or `CIA`. Active STRIDE requires a separate cell with Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service or Elevation of Privilege. The corresponding short forms are `STRIDE-S`, `STRIDE-T`, `STRIDE-R`, `STRIDE-I`, `STRIDE-D` and `STRIDE-E`. Use the table above. A severity at the start of a bullet, numbered item or heading triggers the same checks. A summary such as `No Critical or High findings` does not.

Each remaining active framework needs a canonical ID in each finding. For an inapplicable technique, use a separate cell such as `MITRE_ATLAS N/A: no model interaction` or put `N/A (no model interaction)` in the named column. Every waiver at either level needs at least two words and ten non-whitespace characters. Bare `N/A` and placeholder reasons fail.

The validator checks ASCII ID ranges offline. Reviewers still need to confirm that the technique exists and applies. Either Web or API satisfies OWASP_WEB_API.

| Family | Accepted range |
| --- | --- |
| MITRE ATT&CK | `T1001` through `T1999`, optionally followed by a period and three digits |
| MITRE ATLAS | `AML.T0000` through `AML.T0999`, optional suffix `.000` through `.099` |
| OWASP LLM | `LLM01` through `LLM10` |
| OWASP Web | `A01` through `A10`, optional `:2021` or `:2025` |
| OWASP API | `API1` through `API10`, optional `:2023` |
| OWASP CI/CD | `CICD-SEC-1` through `CICD-SEC-10` |
