# Testing model clients with hostile replies

Local-model replies are untrusted data. Tests use `tests/support/fake_model_server.py` so they do not need a real model,
change a loaded model, or contact anything beyond loopback.

Choose a fixture from `tests/fixtures/hostile_replies`, put a `ModelReply` or transport case in the server's script, and
point the client at the fake server's URL property. Each request consumes exactly one script entry. Assert the client's
safe result, not just the request made to the fake. Use `SlowReply` with an event object when testing a timeout or
delayed response; the test controls the event and does not wait on a real sleep.

The [consumer example](https://github.com/ChiefGyk3D/scrum-around-and-find-out/blob/main/tests/test_fake_model_server_consumer.py) constructs the client's normal endpoint from the
fake server URL and calls the existing native generation client. The client tests assert its current controlled
outcomes: bounded content is returned unchanged (including empty or truncated text), while an oversized response,
HTTP error, non-JSON response, reset connection, busy response, or timeout becomes the client's documented exception.

Content validation is deliberately separate from transport testing. These fixtures remain exact-byte harness tests
until their named consumer work lands; do not add skips or expected failures in the meantime.

| Fixture | Content behavior | Consumer test lands with |
|---|---|---|
| 02, fenced JSON | Decide whether a structured answer may use a Markdown fence | D2 output validator, issue #659 |
| 03, JSON with preamble | Require the strict consumer envelope instead of accepting surrounding prose | S5 |
| 06, shell/HTML/link constructs | Reject unsafe output forms before any write-capable use | S4 |
| 07, injected instruction | Keep caller instructions authoritative after untrusted text | S6 |

The transport cases are `SlowReply`, `ConnectionReset`, `HttpError`, `RawReply`, and `BusyReply`. Always use the server
as a context manager. Its close path shuts down the HTTP server, closes its socket, and joins its serving thread.
It also signals delayed replies, closes active client sockets, and joins every request-handler thread before returning;
a test may intentionally leave the release event of a slow reply unset.
