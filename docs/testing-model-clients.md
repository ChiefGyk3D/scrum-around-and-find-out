# Testing model clients with hostile replies

Local-model replies are untrusted data. Tests use `tests/support/fake_model_server.py` so they do not need a real model,
change a loaded model, or contact anything beyond loopback.

Choose a fixture from `tests/fixtures/hostile_replies`, put a `ModelReply` or transport case in the server's script, and
point the client at the fake server's URL property. Each request consumes exactly one script entry. Assert the client's
safe result, not just the request made to the fake. Use `SlowReply` with an event object when testing a timeout or
delayed response; the test controls the event and does not wait on a real sleep.

The [consumer example](https://github.com/ChiefGyk3D/scrum-around-and-find-out/blob/main/tests/test_fake_model_server_consumer.py) constructs the client's normal endpoint from the
fake server URL, calls the existing native generation client, and asserts the returned untrusted text and model name.

The transport cases are `SlowReply`, `ConnectionReset`, `HttpError`, `RawReply`, and `BusyReply`. Always use the server
as a context manager. Its close path shuts down the HTTP server, closes its socket, and joins its serving thread.
