# Key management

## Supported platforms

Confirmation and reason require terminal input and output on every platform.

| Platform | Passphrase and PIN prompt | Confirmation and reason | Status | How verified |
| --- | --- | --- | --- | --- |
| Linux desktop with a terminal | Terminal; `SSH_ASKPASS_REQUIRE=never` | Terminal | verified 2026-12-08, OpenSSH 10.x, hardware key, terminal prompts | Owner recorded a run with a hardware key |
| Linux desktop dialog with `--gui` | zenity first, then kdialog; needs `DISPLAY` or `WAYLAND_DISPLAY`; any desktop where zenity or kdialog runs | Terminal | unverified | Awaiting a recorded run |
| Linux without a display | Terminal only; `--gui` reports: Graphical display unavailable; run in a terminal with --no-gui. | Terminal | unverified | Awaiting a recorded run |
| macOS terminal | Terminal; `SSH_ASKPASS_REQUIRE=never` | Terminal | unverified | Awaiting a recorded run |
| macOS dialog | osascript | Terminal | unverified | Awaiting a recorded run |
| Windows | Terminal only; second class; the PowerShell dialog backend exists but is untested | Terminal | unverified | Awaiting a recorded run |

Security keys require an OpenSSH build with security-key support. Some operating-system builds of OpenSSH lack it; `ssh-keygen -t ed25519-sk` failing with an unsupported-key-type error is the sign (unverified against vendor documentation).

A row becomes verified only after a recorded run with the date.

### How to verify a platform

Run the support probe using a throwaway path in a new empty temporary directory, then inspect the command help and list the roster read-only:

```sh
probe_dir=$(mktemp -d)
ssh-keygen -t ed25519-sk -f "$probe_dir/probe"
safo approve --help
safo approve keys list
```

The probe creates key files in the temporary directory if successful. Record the date, tool and version, hardware key, and prompt path for a completed platform run.
