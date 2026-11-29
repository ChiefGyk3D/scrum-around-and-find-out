HEADER
# Caller guidance: codex-cyber

This page is for whoever briefs codex-cyber. The model does not read it.

## Use

- Prepend `codex/codex-cyber.prompt.md` to a self-contained prompt. Codex cannot resume a thread across git worktrees, so the preamble and the prompt are the whole standing context.

## Briefing guidance

### Do not

- Expect it to commit inside a git worktree. (`lessons:codexs-sandbox-cannot-commit-inside-a-git-worktree`)
