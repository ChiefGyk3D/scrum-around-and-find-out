# Changelog fragments

Add one changelog fragment for each pull request instead of editing
`CHANGELOG.md`.

Name the file:

```text
<number>.<type>.md
```

`number` is the pull request number. `type` is one of:

- `added`
- `changed`
- `fixed`
- `policy`

The file contains the changelog bullet text without a leading bullet marker.

At release time, run `scripts/collect_changelog.py VERSION DATE`. The script
inserts a grouped release section below the Unreleased block and prints the
fragment paths that the release commit should remove.
