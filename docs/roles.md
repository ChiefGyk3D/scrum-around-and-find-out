# Roles

Give every card an Agent. `agents-status` shows cards without one as `unassigned`.
The lead keeps the board current and gives the review to someone other than the author.

| Role | Who | Responsibility |
|---|---|---|
| Lead | Antigravity or OpenAI Codex | Split work into cards, assign workers, write briefs and check the results. |
| Implementer | Antigravity or Codex | Make the scoped change, test it and report the evidence. |
| Reviewer | A separate Antigravity or Codex worker | Check the diff and reproduce the tests independently. |
| Security reviewer | Codex on Daybreak | Handle security and adversarial reviews and their reports. Stop if the tier is unavailable. |
| Local drafts and triage | Local Ollama through `llm-local` | Summarize logs and draft classifications for review. Keep private material local through review. |
| Paid overflow | Brokered Kimi | Process an eligible text request within a task budget and a signed lease. |
| Maintainer | A person | Decide scope, spending and public voice. Approve each public or production merge. |

See [Dispatch](dispatch.md) for worker selection, [Personas](personas.md) for role definitions
and [safo merge](merge.md) for the separate rules on private development repositories.
