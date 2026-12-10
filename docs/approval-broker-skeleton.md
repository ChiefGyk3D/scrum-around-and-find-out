# Approval broker skeleton

This unreleased skeleton adopts two named systemd sockets and refuses requests; it is not an approval service yet. The client socket in `/run` is owned by root and accessible to the client group at mode 0660. The separate approver socket is owned by the approver user at mode 0600. Both activate one service running as a dedicated user. Child 6 will provide root installation; this code does not install units or create listeners.

Each connection carries one frame: a four-byte unsigned big-endian length followed by that many bytes. Replies are one newline-terminated JSON object with `status` and `code`. A valid request is refused with `not-implemented`; malformed frames use `bad_frame` or `too_large`, and invalid requests can use `bad_json`, `duplicate`, `number`, `unicode`, `depth`, `noncanonical` or `schema`. Overload returns `busy`; internal errors return status `error` and code `internal`. Client requests use strict canonical JSON and the version 1 schema; approver frames are currently refused without parsing.

Frames are limited to 256 KiB and five seconds for reading; writes have a five-second deadline; an admission-full reply has a 0.2-second deadline. There are at most 32 client connections, eight per user, ten client admissions per user per minute, and four approver connections. Shutdown waits up to six seconds for workers. Canonical text is limited to 64 KiB and nesting to 16 containers. These budgets bound work; they do not approve anything.

If a worker has launched, it retains ownership of its connection and reservation even if starting it reports an error. If a worker cannot start, the broker releases its connection slot, attempts a bounded `busy` reply, and continues serving. A client admission still counts toward its rate window.

There is no storage, provider call, credential, signing, or execution of scanned content. The intended scan contract accepts only a complete `pass`: upstream also defines `warn`, `fail`, `incomplete`, and `error`, with exit codes 0, 3, 1, 2, and 2 respectively. Incomplete and error are distinct outcomes despite sharing an exit code. Reason codes describe coverage gaps or errors; none turns an incomplete result into a pass. The skeleton does not yet perform that scan or bind an approval envelope.

Admission reservations release once, including when worker startup reports an error after launch. Accounting inconsistencies are logged without request content.

Review fix: busy replies handle short writes within the deadline, and broker messages use the shared output handler.

The entry point starts only when executed; package discovery can import it without starting the service.
