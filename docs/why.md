# Why

**The hard rule: no hidden work.** Every task, human or agent, has an issue and a board card before work starts, and every
pull request links its issue. See [No hidden work](no-hidden-work.md).

When Antigravity has one worktree and OpenAI Codex has another, a green test in one tells you
nothing about the other. The lead tracks who owns each change and who checked it. See
[Roles](roles.md) and [Dispatch](dispatch.md).

## The board is that one place

A GitHub Project is where the maintainer looks to answer three questions: what is being worked on, by whom (which agent),
and what is waiting on a person. That only works if the board is **complete** (every open issue and pull request of every
repository is on it), **current** (Done means closed or merged, with the date), and **cheap to keep that way** (nobody drags
cards).

## What safo is for

- **Board as code.** `board.yaml` names the fields, options, iterations and views. `safo bootstrap` creates what is missing
  and refuses to edit what exists, because the API call that edits options wipes every item's value.
- **An Action that keeps it current.** `sync` reacts to one issue or pull request event; `reconcile` repairs what an event
  missed, on a schedule; `audit` tells you when the live board and the file disagree.
- **A playbook.** Roles, routing, handoff and limits for a lead, its subagents and the other agents, each with a rule the
  [lessons](lessons.md) earned.

## What it will not do

The board Action runs in your workflow with your App's key. It leaves fields outside its
configuration alone and never reopens a card. Worker runners are separate from the board Action.

## The shape of a good week

The lead breaks work into cards, sets the Agent field, hands each task out with a brief
and checks the result with a fresh reviewer. The maintainer can see which pull requests
have passed CI green and which still need a decision.
