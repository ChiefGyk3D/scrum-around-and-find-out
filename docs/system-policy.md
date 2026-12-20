# System policy

Stage 1 adds a read-only command for checking policy files. It leaves existing
guards and their configuration in place. Running the command installs nothing.

## Check the directory or resolve one file

`safo-system-policy status [--json]` checks the system directory and treats
every entry in it as a policy file. Use `safo-system-policy resolve NAME [--json]`
to check one name. Add `--json` for machine-readable output.

```sh
safo-system-policy status
safo-system-policy resolve policy.yaml --json
```

Use a single filename of up to 64 characters. Start with an ASCII letter or
digit. The remaining characters may also include dots, underscores and hyphens.
Consecutive dots and path separators are invalid.

## Which file wins

The resolver checks the root-owned, read-only system policy in `/etc/safo`
first. A trusted `/etc/safo/policy.yaml` takes precedence over
`~/.config/safo/policy.yaml`. Only an absent system file allows the user
path for that name. If the system directory exists, every entry must pass
the audit before fallback. If the requested file appears during the audit,
the resolver refuses the lookup.

Every directory from the filesystem root through `/etc/safo` must belong to
root. The target `/etc/safo` directory and each system file must not be
group- or world-writable; root-owned sticky directories (such as `/tmp`) are
allowed only for intermediate ancestor components. Each system file must be a
regular file owned by root with exactly one hard link.
The fallback file must belong to the effective user, have exactly one hard
link, and pass the private file checks. Neither lookup follows symbolic links.

`status` reports `absent`, `trusted` or `unsafe`. An unexpected entry such as
a subdirectory makes the directory audit unsafe. `resolve` reports `system`, `user` or `missing` on success.

| Exit code | Meaning |
| --- | --- |
| 0 | The system policy is absent or passed the trust checks. Check the output to distinguish these cases. |
| 2 | The check refused an unsafe lookup. Stop and inspect the reported problem. |

The checks fail closed on signs of tampering. For example, a symlink or a
group-writable system policy triggers refusal even when a user copy exists.
The commands check metadata. When loading content, the reader uses the
verified file descriptor and refuses a file that changes during the read
or exceeds the default limit of 65,536 bytes. A refusal never authorizes
fallback to the user copy.

## Reading JSON policies

`read_policy_bytes()` is the raw transport primitive. It checks the file and
returns its source and bytes without interpreting the contents.

JSON policy consumers must use `read_policy_json()`. It reads through
`read_policy_bytes()`, parses with the bounded JSON loader (`src/safo/bounded.py`,
`loads(raw, MAX_POLICY_BYTES)`), and returns the source and a JSON object. It
refuses malformed UTF-8 or JSON, duplicate keys, non-finite numbers, non-object
roots and files over 65,536 bytes.

Before applying a policy, validate the object against a closed schema. Reject
unknown fields, missing required fields and invalid types or values. Stop on
any read, parse or validation error, even if a user copy exists.

## Separation of duties

An administrator controls the system files. Agents running as ordinary users
can read them but cannot replace them. Keep review and approval separate on
the forge as well. Give the agent proposing a change a separate identity
from the person who approves it. The local resolver cannot enforce that
separation or change repository permissions.
