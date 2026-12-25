# SPDX-License-Identifier: Apache-2.0
"""The client against the fake: retries, rate limits, pagination, dry run, and what it must never send."""

from __future__ import annotations

import io
import json
from dataclasses import dataclass
from typing import Any

import pytest

from fakegh import FakeGitHub, GqlError
from fakegh.core import Fault
from safo.errors import ApiError, AuthError, ConfigError, RateLimitedError, SafoError, UnknownOutcomeError
from safo.graphql import Client, is_mutation, operation_name

FIELDS = """query ProjectFieldsOrg($login: String!, $number: Int!, $endCursor: String) {
  organization(login: $login) { projectV2(number: $number) {
    fields(first: 100, after: $endCursor) { pageInfo { hasNextPage endCursor } nodes { id name } }
  } }
}"""
META = """query ProjectMetaOrg($login: String!, $number: Int!) {
  organization(login: $login) { projectV2(number: $number) { id title number items { totalCount } } }
}"""
VARS = {"login": "acme", "number": 1}


def world(fake: FakeGitHub, extra_fields: int = 0) -> None:
    project = fake.add_project("organization", "acme", 1, "Board")
    for i in range(extra_fields):
        fake.add_field(project, f"Extra {i}", "TEXT")


def test_operation_names_are_read_from_the_document() -> None:
    assert operation_name(META) == "ProjectMetaOrg"
    assert not is_mutation(META)
    assert is_mutation("mutation Add($x: ID!) { a }")
    with pytest.raises(SafoError):
        operation_name("{ viewer { login } }")


def test_a_query_carries_the_operation_name_and_a_bearer_token(fake: FakeGitHub, client: Client) -> None:
    world(fake)
    data = client.execute(META, VARS)
    assert data["organization"]["projectV2"]["title"] == "Board"
    assert fake.requests == ["ProjectMetaOrg"]


def test_a_401_is_an_auth_error_that_never_prints_the_token(fake: FakeGitHub) -> None:
    bad = Client("ghp_SECRETSECRETSECRET", fake.url, sleep=lambda s: None)
    with pytest.raises(AuthError) as err:
        bad.execute(META, VARS)
    assert "ghp_SECRETSECRETSECRET" not in str(err.value)
    assert "ghp_SECRETSECRETSECRET" not in repr(bad)


def test_a_secondary_rate_limit_with_retry_after_waits_that_long_and_retries(
    fake: FakeGitHub, client: Client, sleeps: list[float]
) -> None:
    world(fake)
    fake.faults.append(Fault(403, {"Retry-After": "7"}, '{"message": "secondary rate limit"}', times=2))
    assert client.execute(META, VARS)["organization"]["projectV2"]["number"] == 1
    assert sleeps == [7.0, 7.0]


def test_a_secondary_rate_limit_without_retry_after_backs_off_by_attempt(
    fake: FakeGitHub, client: Client, sleeps: list[float]
) -> None:
    world(fake)
    body = '{"message": "You have exceeded a secondary rate limit. Please wait a few minutes."}'
    fake.faults.append(Fault(403, {}, body, times=2))
    client.execute(META, VARS)
    assert sleeps == [60.0, 120.0]


def test_a_rate_limit_that_never_ends_is_a_rate_limited_error_after_the_last_attempt(
    fake: FakeGitHub, sleeps: list[float]
) -> None:
    world(fake)
    fake.faults.append(Fault(429, {"Retry-After": "1"}, "{}", times=99))
    c = Client(fake.token, fake.url, sleep=sleeps.append, max_attempts=3)
    with pytest.raises(RateLimitedError):
        c.execute(META, VARS)
    assert len(sleeps) == 2


def test_a_reset_further_away_than_we_will_wait_is_not_waited_for(fake: FakeGitHub, sleeps: list[float]) -> None:
    world(fake)
    fake.faults.append(Fault(403, {"Retry-After": "3600"}, "{}", times=1))
    c = Client(fake.token, fake.url, sleep=sleeps.append, max_wait=120)
    with pytest.raises(RateLimitedError):
        c.execute(META, VARS)
    assert sleeps == []


def test_a_plain_403_is_a_refusal_not_a_rate_limit(fake: FakeGitHub, client: Client, sleeps: list[float]) -> None:
    fake.faults.append(Fault(403, {}, '{"message": "Resource not accessible by integration"}', times=1))
    with pytest.raises(AuthError, match="Projects"):
        client.execute(META, VARS)
    assert sleeps == [] and fake.requests == ["ProjectMetaOrg"]


def test_a_502_is_retried_with_backoff_and_then_succeeds(fake: FakeGitHub, client: Client, sleeps: list[float]) -> None:
    world(fake)
    fake.faults.append(Fault(502, {}, "bad gateway", times=2))
    client.execute(META, VARS)
    assert sleeps == [2.0, 4.0]


def test_a_503_that_never_clears_is_an_api_error(fake: FakeGitHub, sleeps: list[float]) -> None:
    fake.faults.append(Fault(503, {}, "", times=99))
    c = Client(fake.token, fake.url, sleep=sleeps.append, max_attempts=3)
    with pytest.raises(ApiError, match="503"):
        c.execute(META, VARS)


def test_an_unreachable_server_is_an_api_error_without_a_traceback(sleeps: list[float]) -> None:
    c = Client("t", "http://127.0.0.1:9/graphql", sleep=sleeps.append, max_attempts=2)
    with pytest.raises(ApiError, match="could not reach GitHub"):
        c.execute(META, VARS)


def test_missing_scopes_say_how_to_get_them(fake: FakeGitHub, client: Client) -> None:
    def needs_scope(f: FakeGitHub, v: dict[str, object]) -> dict[str, object]:
        raise GqlError("INSUFFICIENT_SCOPES", "Your token has not been granted the required scopes: ['read:project']")

    fake.handlers["NeedsScope"] = needs_scope
    with pytest.raises(AuthError, match="gh auth refresh -s project"):
        client.execute("query NeedsScope { viewer { login } }")


def test_pagination_follows_end_cursor_across_three_pages(fake: FakeGitHub, client: Client) -> None:
    fake.page_size = 2
    world(fake, extra_fields=2)  # Title, Assignees, Labels + 2 = 5 fields: pages of 2, 2, 1
    names = [n["name"] for n in client.nodes(FIELDS, VARS, ("organization", "projectV2", "fields"))]
    assert names == ["Title", "Assignees", "Labels", "Extra 0", "Extra 1"]
    assert fake.requests == ["ProjectFieldsOrg"] * 3


def test_pagination_through_a_missing_path_is_not_found(fake: FakeGitHub, client: Client) -> None:
    fake.add_owner("organization", "acme")
    with pytest.raises(ApiError, match="nothing at"):
        list(client.nodes(FIELDS, VARS, ("organization", "projectV2", "fields")))


def test_a_dry_run_sends_no_mutation_and_says_what_it_would_have_sent(fake: FakeGitHub) -> None:
    world(fake)
    out = io.StringIO()
    c = Client(fake.token, fake.url, dry_run=True, out=out)
    result = c.execute("mutation AddItem($p: ID!) { x }", {"p": "PVT_1"}, dry_result={"ok": True})
    assert result == {"ok": True}
    assert c.skipped == 1 and fake.requests == []
    assert 'dry run: would AddItem {"p": "PVT_1"}' in out.getvalue()
    c.execute(META, VARS)  # a query still goes out
    assert fake.requests == ["ProjectMetaOrg"]


def test_update_project_v2_field_is_never_sent(fake: FakeGitHub, client: Client) -> None:
    doc = (
        "mutation UpdateField($input: UpdateProjectV2FieldInput!) "
        "{ updateProjectV2Field(input: $input) { clientMutationId } }"
    )
    with pytest.raises(SafoError, match="updateProjectV2Field is never sent"):
        client.execute(doc, {"input": {"fieldId": "F", "singleSelectOptions": []}})
    assert fake.requests == []


def test_plain_http_is_refused_except_for_loopback() -> None:
    with pytest.raises(ConfigError, match="https"):
        Client("t", "http://api.example.org/graphql")
    Client("t", "http://127.0.0.1:1/graphql")
    Client("t", "https://api.github.com/graphql")


def test_a_redirect_response_is_refused_not_followed(sleeps: list[float]) -> None:
    """The token must never follow a redirect to another server."""
    from urllib.parse import urlsplit

    # Create first fake server (the endpoint)
    fake1 = FakeGitHub()
    with fake1.serve():
        fake2 = FakeGitHub()
        with fake2.serve():
            # Make fake1 redirect to fake2
            port2 = urlsplit(fake2.url).port
            fake1.faults.append(
                Fault(
                    302,
                    {"Location": f"http://127.0.0.1:{port2}/graphql"},
                    "{}",
                    times=1,
                )
            )

            c = Client(fake1.token, fake1.url, sleep=sleeps.append)
            with pytest.raises(ApiError, match="302"):
                c.execute(META, VARS)

            # Server 2 must not have received any requests
            assert fake2.requests == [], "token leaked to redirect target"


def test_retry_after_with_nan_or_negative_falls_back_to_backoff(sleeps: list[float]) -> None:
    fake = FakeGitHub()
    with fake.serve():
        world(fake)
        # Retry-After: nan (which float() accepts) - persist for multiple attempts
        fake.faults.append(Fault(403, {"Retry-After": "nan"}, '{"message": "rate limit"}', times=99))
        c = Client(fake.token, fake.url, sleep=sleeps.append, max_attempts=2)
        with pytest.raises(RateLimitedError):
            c.execute(META, VARS)
        # Should have used fallback, not nan
        assert len(sleeps) == 1
        assert sleeps[0] == 60.0


def test_x_ratelimit_reset_with_invalid_value_falls_back(sleeps: list[float]) -> None:
    fake = FakeGitHub()
    with fake.serve():
        world(fake)
        fake.faults.append(
            Fault(
                403,
                {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "not-a-number"},
                '{"message": "rate limit"}',
                times=99,
            )
        )
        c = Client(fake.token, fake.url, sleep=sleeps.append, max_attempts=2)
        with pytest.raises(RateLimitedError):
            c.execute(META, VARS)
        # Should not have raised ValueError; should have waited with computed backoff
        assert len(sleeps) == 1
        assert sleeps[0] == 60.0  # fallback: min(120.0, 60.0 * 1)


def test_pagination_with_null_end_cursor_raises_error(fake: FakeGitHub, client: Client) -> None:
    fake.page_size = 2
    project = fake.add_project("organization", "acme", 1, "Board")
    fake.add_field(project, "Extra 0", "TEXT")
    fake.add_field(project, "Extra 1", "TEXT")

    # Make the fake server return hasNextPage=true but endCursor=null on second page
    def broken_fields(f: FakeGitHub, v: dict[str, object]) -> dict[str, object]:
        from fakegh.reads import _field_json

        start = int(str(v.get("endCursor") or 0))
        end = min(start + f.page_size, len(project.fields))
        if end < len(project.fields):
            # Second page: set endCursor to None
            return {
                "organization": {
                    "projectV2": {
                        "fields": {
                            "pageInfo": {"hasNextPage": True, "endCursor": None},
                            "nodes": [_field_json(f) for f in project.fields[start:end]],
                        }
                    }
                }
            }
        return {"organization": {"projectV2": {"fields": fake.connection([_field_json(f) for f in project.fields], v)}}}

    fake.handlers["ProjectFieldsOrg"] = broken_fields
    with pytest.raises(ApiError, match="endCursor is null or empty"):
        list(client.nodes(FIELDS, VARS, ("organization", "projectV2", "fields")))


def test_pagination_with_too_many_pages_raises_error(fake: FakeGitHub, client: Client) -> None:
    fake.page_size = 1
    project = fake.add_project("organization", "acme", 1, "Board")
    # Add many fields to exceed MAX_PAGES
    for i in range(1100):
        fake.add_field(project, f"Field {i}", "TEXT")

    with pytest.raises(ApiError, match=r"exceeded.*pages"):
        list(client.nodes(FIELDS, VARS, ("organization", "projectV2", "fields")))


def test_a_200_response_with_non_json_body_is_an_api_error(fake: FakeGitHub, client: Client) -> None:
    def bad_json(f: FakeGitHub, v: dict[str, object]) -> dict[str, object]:
        raise Exception("should not reach here")

    fake.handlers["BadJSON"] = bad_json

    # Inject a response that bypasses the handler
    fake.faults.append(Fault(200, {}, "not valid json", times=1, op="BadJSON"))
    with pytest.raises(ApiError, match="invalid JSON"):
        client.execute("query BadJSON { x }")


def test_a_200_response_with_no_data_and_no_errors_is_an_api_error(fake: FakeGitHub, client: Client) -> None:
    fake.faults.append(Fault(200, {}, "{}", times=1, op="EmptyResponse"))
    with pytest.raises(ApiError, match="neither errors nor data"):
        client.execute("query EmptyResponse { x }")


def test_generic_errors_in_response_are_api_errors(fake: FakeGitHub, client: Client) -> None:
    def generic_error(f: FakeGitHub, v: dict[str, object]) -> dict[str, object]:
        raise GqlError("INTERNAL", "Something went wrong")

    fake.handlers["GenericError"] = generic_error
    with pytest.raises(ApiError, match="Something went wrong"):
        client.execute("query GenericError { x }")


def test_in_body_rate_limited_error_retries(fake: FakeGitHub, sleeps: list[float]) -> None:
    world(fake)

    def rate_limited(f: FakeGitHub, v: dict[str, object]) -> dict[str, object]:
        raise GqlError("RATE_LIMITED", "Rate limited by GraphQL API")

    fake.handlers["RateLimitedQuery"] = rate_limited
    doc = "query RateLimitedQuery { x }"

    c = Client(fake.token, fake.url, sleep=sleeps.append, max_attempts=3)
    with pytest.raises(ApiError, match="Rate limited"):
        c.execute(doc)

    # Should have slept twice (for attempts 1 and 2, not on the last attempt)
    assert len(sleeps) == 2


def test_a_mutation_that_commits_then_drops_connection_raises_unknown_outcome(fake: FakeGitHub, client: Client) -> None:
    """A mutation whose outcome is unknown (connection dropped after send) must raise UnknownOutcomeError."""
    world(fake)

    def add_item(f: FakeGitHub, v: dict[str, object]) -> dict[str, object]:
        # This handler commits the mutation to the fake's state
        return {"ok": True}

    fake.handlers["AddItem"] = add_item

    # Set up a fault that commits the mutation then drops the connection
    fake.faults.append(Fault(200, {}, "{}", times=1, op="AddItem", commit_then_drop=True))

    doc = "mutation AddItem($p: ID!) { x }"
    with pytest.raises(UnknownOutcomeError, match="may or may not have been applied"):
        client.execute(doc, {"p": "PVT_1"})

    # The mutation should have been recorded (it was processed before the drop)
    assert len(fake.mutations_named("AddItem")) == 1


def test_a_query_still_retries_on_5xx(fake: FakeGitHub, client: Client, sleeps: list[float]) -> None:
    """Queries should still retry on 502/503."""
    world(fake)
    fake.faults.append(Fault(502, {}, "bad gateway", times=1, op="ProjectMetaOrg"))
    result = client.execute(META, VARS)
    assert result["organization"]["projectV2"]["number"] == 1
    # Should have slept once before retrying
    assert len(sleeps) == 1


def test_a_200_response_with_non_dict_json_raises_api_error(fake: FakeGitHub, client: Client) -> None:
    """A 200 response with JSON that is not an object (null, array, number) must raise ApiError."""
    fake.faults.append(Fault(200, {}, "null", times=1, op="NonDictJson"))
    with pytest.raises(ApiError, match="non-object JSON"):
        client.execute("query NonDictJson { x }")

    fake.faults.append(Fault(200, {}, "[]", times=1, op="ArrayJson"))
    with pytest.raises(ApiError, match="non-object JSON"):
        client.execute("query ArrayJson { x }")

    fake.faults.append(Fault(200, {}, "42", times=1, op="NumberJson"))
    with pytest.raises(ApiError, match="non-object JSON"):
        client.execute("query NumberJson { x }")


def test_a_200_response_with_null_data_and_no_errors_raises_api_error(fake: FakeGitHub, client: Client) -> None:
    """A 200 response with {"data": null} and no errors must raise ApiError."""
    fake.faults.append(Fault(200, {}, '{"data": null}', times=1, op="NullData"))
    with pytest.raises(ApiError, match="null data"):
        client.execute("query NullData { x }")


def test_invalid_x_ratelimit_reset_with_rate_limit_signals_still_retries(fake: FakeGitHub, sleeps: list[float]) -> None:
    """A 403 with X-RateLimit-Remaining=0 but invalid reset should still be treated as rate limited."""
    fake = FakeGitHub()
    with fake.serve():
        world(fake)
        # Create a fault with: secondary rate limit body signal, remaining=0, but invalid reset
        fake.faults.append(
            Fault(
                403,
                {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "nan"},
                '{"message": "You have exceeded a secondary rate limit"}',
                times=99,
            )
        )
        c = Client(fake.token, fake.url, sleep=sleeps.append, max_attempts=2)
        with pytest.raises(RateLimitedError):
            c.execute(META, VARS)
        # Should have waited based on secondary rate limit signal
        assert len(sleeps) == 1


def test_mutation_with_partial_data_and_rate_limited_error_raises_unknown_outcome(
    fake: FakeGitHub, client: Client
) -> None:
    """A mutation returning partial data plus RATE_LIMITED error is unknown outcome, not a retry."""
    world(fake)

    def partial_mutation(f: FakeGitHub, v: dict[str, object]) -> dict[str, object]:
        raise GqlError(
            "RATE_LIMITED",
            "Rate limit reached",
            {"addItem": {"id": "ITEM_1"}},  # Partial success
        )

    fake.handlers["AddItem"] = partial_mutation
    doc = "mutation AddItem($p: ID!) { addItem(id: $p) { id } }"

    with pytest.raises(UnknownOutcomeError, match="may or may not have been applied") as exc_info:
        client.execute(doc, {"p": "PVT_1"})

    # Verify that partial data is preserved
    assert exc_info.value.data == {"addItem": {"id": "ITEM_1"}}
    # Verify that exactly one request was made (no retry)
    assert len(fake.requests) == 1


def test_mutation_with_null_data_and_rate_limited_error_raises_unknown_outcome(
    fake: FakeGitHub, client: Client
) -> None:
    """A mutation returning null data plus RATE_LIMITED error is unknown outcome."""
    world(fake)

    def null_mutation(f: FakeGitHub, v: dict[str, object]) -> dict[str, object]:
        raise GqlError("RATE_LIMITED", "Rate limit reached", None)

    fake.handlers["NullMutation"] = null_mutation
    doc = "mutation NullMutation { x }"

    with pytest.raises(UnknownOutcomeError, match="may or may not have been applied") as exc_info:
        client.execute(doc)

    # Verify that null data is preserved
    assert exc_info.value.data is None
    # Verify that exactly one request was made (no retry)
    assert len(fake.requests) == 1


def test_query_with_in_body_rate_limited_still_retries(fake: FakeGitHub, sleeps: list[float]) -> None:
    """Queries with in-body RATE_LIMITED error still retry and succeed."""
    fake = FakeGitHub()
    with fake.serve():
        world(fake)

        call_count = 0

        def rate_limited_then_success(f: FakeGitHub, v: dict[str, object]) -> dict[str, object]:
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                raise GqlError("RATE_LIMITED", "Rate limited by GraphQL API")
            return {"test": "result"}

        fake.handlers["TestQuery"] = rate_limited_then_success
        doc = "query TestQuery { test }"

        c = Client(fake.token, fake.url, sleep=sleeps.append, max_attempts=3)
        result = c.execute(doc)

        # Should have retried once and succeeded
        assert result == {"test": "result"}
        assert call_count == 2
        assert len(sleeps) == 1


# -- the one rule for mutations ------------------------------------------------------------------
#
# After a mutation has been sent, only HTTP 200 with a JSON object, `data` an object and no errors
# is success. Everything else is an unknown outcome and is never sent twice. Only a refusal that
# proves the server never ran it (nothing sent, 401, an HTTP-level rate limit) keeps its own error.

ADD = "mutation AddItem($p: ID!) { addItem(id: $p) { id } }"
PARTIAL = {"addItem": {"id": "ITEM_1"}}
PARTIAL_JSON = '{"addItem": {"id": "ITEM_1"}}'


def _err(kind: str, message: str) -> dict[str, str]:
    return {"type": kind, "message": message}


@dataclass
class Row:
    name: str
    fault: Fault
    expect: type[Exception] | None  # None means a clean success
    requests: int = 1
    data: dict[str, Any] | None = None
    errors: list[dict[str, Any]] | None = None
    status: int | None = None
    committed: bool = False  # the fake applied the mutation before it answered
    timeout: float = 30.0  # generous: a loaded runner can stall a healthy answer past a tight socket timeout


def _answer(status: int, body: str, **kw: Any) -> Fault:
    return Fault(status, kw.pop("headers", {}), body, times=99, op="AddItem", **kw)


ROWS = [
    # -- the request went out and the answer cannot be trusted
    Row("drop after commit", _answer(200, "{}", commit_then_drop=True), UnknownOutcomeError, committed=True),
    # the one row that wants a short timeout: the server stalls well past it, so the result holds at any speed
    Row("timeout", _answer(200, '{"data": {}}', delay=2.0), UnknownOutcomeError, timeout=0.2),
    *[
        Row(f"http {code}", _answer(code, "gateway", commit=True), UnknownOutcomeError, status=code, committed=True)
        for code in (500, 502, 503, 504)
    ],
    *[
        Row(f"http {code}", _answer(code, "{}", commit=True), UnknownOutcomeError, status=code, committed=True)
        for code in (201, 204, 302, 400, 404, 418)
    ],
    Row(
        "403 without a rate-limit signal",
        _answer(403, "{}", commit=True),
        UnknownOutcomeError,
        status=403,
        committed=True,
    ),
    Row("invalid JSON", _answer(200, "not json", commit=True), UnknownOutcomeError, status=200, committed=True),
    Row("empty body", _answer(200, "", commit=True), UnknownOutcomeError, status=200, committed=True),
    *[
        Row(f"non-object {body}", _answer(200, body, commit=True), UnknownOutcomeError, status=200, committed=True)
        for body in ("null", "[]", "42", '"x"')
    ],
    Row("data missing", _answer(200, "{}", commit=True), UnknownOutcomeError, status=200, committed=True),
    Row("data null", _answer(200, '{"data": null}', commit=True), UnknownOutcomeError, status=200, committed=True),
    Row("data a list", _answer(200, '{"data": []}', commit=True), UnknownOutcomeError, status=200, committed=True),
    Row("data a string", _answer(200, '{"data": "x"}', commit=True), UnknownOutcomeError, status=200, committed=True),
    Row(
        "errors null beside data",
        _answer(200, '{"data": {"addItem": null}, "errors": null}', commit=True),
        UnknownOutcomeError,
        data={"addItem": None},
        status=200,
        committed=True,
    ),
    # -- an error entry of any kind, with or without partial data
    *[
        Row(
            f"{kind} with partial data",
            _answer(200, json.dumps({"data": PARTIAL, "errors": [_err(kind, "boom")]}), commit=True),
            UnknownOutcomeError,
            data=PARTIAL,
            errors=[_err(kind, "boom")],
            status=200,
            committed=True,
        )
        for kind in ("RATE_LIMITED", "INSUFFICIENT_SCOPES", "NOT_FOUND", "FORBIDDEN", "INTERNAL")
    ],
    *[
        Row(
            f"{kind} with null data",
            _answer(200, json.dumps({"data": None, "errors": [_err(kind, "boom")]}), commit=True),
            UnknownOutcomeError,
            errors=[_err(kind, "boom")],
            status=200,
            committed=True,
        )
        for kind in ("RATE_LIMITED", "INSUFFICIENT_SCOPES", "NOT_FOUND", "FORBIDDEN", "INTERNAL")
    ],
    Row(
        "errors without data",
        _answer(200, json.dumps({"errors": [_err("INTERNAL", "boom")]}), commit=True),
        UnknownOutcomeError,
        errors=[_err("INTERNAL", "boom")],
        status=200,
        committed=True,
    ),
    Row(
        "one root field applied, another out of scope",
        _answer(
            200,
            json.dumps(
                {
                    "data": {"addItem": {"id": "ITEM_1"}, "removeLabel": None},
                    "errors": [_err("INSUFFICIENT_SCOPES", "removeLabel needs a scope")],
                }
            ),
            commit=True,
        ),
        UnknownOutcomeError,
        data={"addItem": {"id": "ITEM_1"}, "removeLabel": None},
        errors=[_err("INSUFFICIENT_SCOPES", "removeLabel needs a scope")],
        status=200,
        committed=True,
    ),
    # -- refused before the server ran it: typed errors, and the bounded retry for rate limits
    Row("401", _answer(401, "{}"), AuthError),
    Row("rate limit that never ends", _answer(429, "{}", headers={"Retry-After": "1"}), RateLimitedError, requests=3),
    Row("reset too far away", _answer(403, "{}", headers={"Retry-After": "3600"}), RateLimitedError),
    # -- the clean successes
    Row("clean 200", _answer(200, json.dumps({"data": PARTIAL}), commit=True), None, data=PARTIAL, committed=True),
    Row(
        "clean 200 with an empty errors list",
        _answer(200, json.dumps({"data": PARTIAL, "errors": []}), commit=True),
        None,
        data=PARTIAL,
        committed=True,
    ),
]


@pytest.mark.parametrize("row", ROWS, ids=lambda r: r.name)
def test_a_mutation_is_only_a_success_when_the_answer_is_clean(fake: FakeGitHub, row: Row) -> None:
    world(fake)
    fake.faults.append(row.fault)
    waits: list[float] = []
    c = Client(fake.token, fake.url, sleep=waits.append, max_attempts=3, max_wait=120, timeout=row.timeout)

    if row.expect is None:
        assert c.execute(ADD, {"p": "PVT_1"}) == row.data
    else:
        with pytest.raises(row.expect) as caught:
            c.execute(ADD, {"p": "PVT_1"})
        err = caught.value
        assert type(err) is row.expect  # not a subclass: UnknownOutcomeError must not pass for ApiError
        assert fake.token not in str(err)
        if isinstance(err, UnknownOutcomeError):
            assert "may or may not have been applied" in str(err)
            assert "AddItem" in str(err)
            assert err.data == row.data
            assert err.errors == (row.errors or [])
            assert err.status == row.status
    assert len(fake.requests) == row.requests
    assert len(fake.mutations_named("AddItem")) == (1 if row.committed else 0)
    if row.expect is UnknownOutcomeError:
        assert waits == []  # an unknown outcome is never retried, so never backed off for


def test_a_rate_limit_before_execution_is_retried_and_the_mutation_runs_once(fake: FakeGitHub) -> None:
    world(fake)
    fake.handlers["AddItem"] = lambda f, v: PARTIAL
    fake.faults.append(Fault(403, {"Retry-After": "7"}, '{"message": "secondary rate limit"}', times=2, op="AddItem"))
    waits: list[float] = []
    c = Client(fake.token, fake.url, sleep=waits.append)
    assert c.execute(ADD, {"p": "PVT_1"}) == PARTIAL
    assert waits == [7.0, 7.0]
    assert len(fake.requests) == 3  # two refusals, then the one that ran
    assert len(fake.mutations_named("AddItem")) == 1


def test_a_mutation_that_cannot_connect_is_not_an_unknown_outcome(sleeps: list[float]) -> None:
    """Nothing was sent, so the caller knows the change was not made; it is not asked to reconcile."""
    c = Client("t", "http://127.0.0.1:9/graphql", sleep=sleeps.append, max_attempts=3)
    with pytest.raises(ApiError, match="could not reach GitHub") as caught:
        c.execute(ADD, {"p": "PVT_1"})
    assert type(caught.value) is ApiError
    assert sleeps == [] and c.requests == 0


def test_a_mutation_spread_over_lines_gets_the_same_rule(fake: FakeGitHub, client: Client) -> None:
    """Mutation detection must not depend on layout."""
    world(fake)
    fake.faults.append(_answer(200, "not json", commit=True))
    with pytest.raises(UnknownOutcomeError):
        client.execute("mutation   AddItem ($p: ID!)\n{ addItem(id: $p) { id } }", {"p": "PVT_1"})
    assert len(fake.requests) == 1


def _fields_page(info: Any, nodes: Any) -> Any:
    def handler(f: FakeGitHub, v: dict[str, object]) -> dict[str, object]:
        return {"organization": {"projectV2": {"fields": {"pageInfo": info, "nodes": nodes}}}}

    return handler


@pytest.mark.parametrize(
    ("info", "nodes", "message"),
    [
        ({"hasNextPage": None, "endCursor": "1"}, [], "hasNextPage"),
        ({"hasNextPage": "false", "endCursor": "1"}, [], "hasNextPage"),
        ({"endCursor": "1"}, [], "hasNextPage"),
        (None, [], "hasNextPage"),
        ({"hasNextPage": False, "endCursor": None}, [None], "null node"),
        ({"hasNextPage": False, "endCursor": None}, None, "no list of nodes"),
    ],
)
def test_a_connection_that_cannot_be_read_in_full_is_malformed_not_a_silent_stop(
    fake: FakeGitHub, client: Client, info: Any, nodes: Any, message: str
) -> None:
    from safo.errors import MalformedDataError

    world(fake)
    fake.handlers["ProjectFieldsOrg"] = _fields_page(info, nodes)
    with pytest.raises(MalformedDataError, match=message):
        list(client.nodes(FIELDS, VARS, ("organization", "projectV2", "fields")))


def test_a_null_mutation_payload_with_no_errors_is_an_unknown_outcome(fake: FakeGitHub, client: Client) -> None:
    fake.handlers["Touch"] = lambda f, v: {"touchThing": None}
    with pytest.raises(UnknownOutcomeError, match="payload was null") as caught:
        client.execute("mutation Touch($input: ID!) { touchThing(input: $input) { id } }", {"input": "x"})
    assert caught.value.status == 200


def test_mutate_returns_requires_an_id_at_the_path(fake: FakeGitHub, client: Client) -> None:
    from safo.mutation import mutate

    doc = "mutation Touch($input: ID!) { touchThing(input: $input) { thing { id } } }"
    fake.handlers["Touch"] = lambda f, v: {"touchThing": {"thing": {"name": "no id"}}}
    with pytest.raises(UnknownOutcomeError, match=r"carried no touchThing\.thing\.id"):
        mutate(client, doc, {"input": "x"}, returns=("touchThing", "thing"))
    fake.handlers["Touch"] = lambda f, v: {"touchThing": {"thing": {"id": "T1"}}}
    assert mutate(client, doc, {"input": "x"}, returns=("touchThing", "thing"))["touchThing"]["thing"]["id"] == "T1"


def test_queries_reuse_http11_keep_alive_connection_and_mutations_use_fresh_connection() -> None:
    """Read-only queries reuse a persistent HTTP/1.1 keep-alive socket; mutations always open a fresh socket."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    accepted = 0
    lock = threading.Lock()

    class CountingServer(ThreadingHTTPServer):
        def get_request(self) -> Any:
            nonlocal accepted
            req = super().get_request()
            with lock:
                accepted += 1
            return req

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length) or b"{}")
            op = body.get("operationName")
            if op == "AddItem":
                payload = json.dumps({"data": {"addItem": {"id": "ITEM_1"}}}).encode()
            else:
                payload = json.dumps({"data": {"viewer": {"login": "octocat"}}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = CountingServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}/graphql"
    try:
        with Client("t", url, sleep=lambda _s: None) as c:
            for _ in range(5):
                assert c.execute("query Viewer { viewer { login } }") == {"viewer": {"login": "octocat"}}
            assert accepted == 1, "5 sequential queries should reuse one HTTP/1.1 keep-alive connection"
            # Mutations must NEVER reuse the pooled socket so before_send certainty stays exact.
            assert c.execute(ADD, {"p": "PVT_1"}) == {"addItem": {"id": "ITEM_1"}}
            assert accepted == 2
        assert len(c._pool) == 0
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_query_recovers_transparently_when_idle_keep_alive_socket_closes() -> None:
    """If the server closes an idle keep-alive socket, the next query recovers on a fresh socket without sleeping."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    calls = 0

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self) -> None:
            nonlocal calls
            calls += 1
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            payload = json.dumps({"data": {"ok": calls}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            if calls == 1:
                # Server drops the socket right after sending an HTTP/1.1 keep-alive response.
                self.close_connection = True

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}/graphql"
    waits: list[float] = []
    try:
        with Client("t", url, sleep=waits.append) as c:
            assert c.execute("query Ping { ok }") == {"ok": 1}
            assert c.execute("query Ping { ok }") == {"ok": 2}
        assert waits == []
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_malformed_framing_on_keep_alive_connection_discards_socket() -> None:
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            raw = b"HTTP/1.1 200 OK\r\nContent-Length: +10\r\n\r\n0123456789"
            self.wfile.write(raw)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}/graphql"
    try:
        with Client("t", url, sleep=lambda _s: None) as c:
            with pytest.raises(ApiError, match="framing"):
                c.execute("query Bad { x }")
            assert len(c._pool) == 0
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


@pytest.mark.parametrize(
    "bad_url",
    [
        "https://user:pass@api.github.com/graphql",
        "https://api.github.com/graphql\r\nX-Injected: 1",
        "https:///graphql",
        "https://api.github.com:badport/graphql",
    ],
)
def test_url_with_userinfo_bad_port_or_control_chars_is_refused(bad_url: str) -> None:
    with pytest.raises(ConfigError):
        Client("t", bad_url)


@pytest.mark.parametrize("bad_errors", [{}, "", 0, False, "oops", ["not-an-object"], [None]])
def test_query_with_malformed_errors_field_raises_malformed_data_error(
    fake: FakeGitHub, client: Client, bad_errors: Any
) -> None:
    from safo.errors import MalformedDataError

    payload = json.dumps({"data": {"ok": True}, "errors": bad_errors})
    fake.faults.append(Fault(200, {}, payload, times=1, op="BadErrors"))
    with pytest.raises(MalformedDataError, match="errors that are not a list of objects"):
        client.execute("query BadErrors { ok }")


@pytest.mark.parametrize("ok_errors", [None, []])
def test_query_with_null_or_empty_errors_list_succeeds(fake: FakeGitHub, client: Client, ok_errors: Any) -> None:
    payload = json.dumps({"data": {"ok": True}, "errors": ok_errors})
    fake.faults.append(Fault(200, {}, payload, times=1, op="CleanErrors"))
    assert client.execute("query CleanErrors { ok }") == {"ok": True}


@pytest.mark.parametrize(
    ("kind", "expected"),
    [
        ("INTERNAL", ApiError),
        ("NOT_FOUND", ApiError),
        ("INSUFFICIENT_SCOPES", AuthError),
    ],
)
def test_graphql_error_redacts_bearer_token(fake: FakeGitHub, kind: str, expected: type[Exception]) -> None:
    secret = "ghp_SUPERSECRETTOKEN987654321"
    fake.token = secret
    c = Client(secret, fake.url, sleep=lambda _s: None)

    def leaky_error(f: FakeGitHub, v: dict[str, object]) -> dict[str, object]:
        raise GqlError(kind, f"Upstream echoed token {secret} in error", {"echo": secret})

    fake.handlers["LeakyQuery"] = leaky_error
    with pytest.raises(expected) as caught:
        c.execute("query LeakyQuery { x }")
    err = caught.value
    assert secret not in str(err)
    assert "[REDACTED]" in str(err)
    if isinstance(err, ApiError):
        assert secret not in json.dumps(err.errors)
        assert secret not in json.dumps(err.data)


@pytest.mark.parametrize("env_key", ["ALL_PROXY", "all_proxy"])
def test_all_proxy_routes_https_and_http_requests_through_proxy_and_respects_no_proxy(
    monkeypatch: pytest.MonkeyPatch, env_key: str
) -> None:
    """ALL_PROXY / all_proxy must actively route HTTPS and HTTP requests through the proxy, not bypass it."""
    import socket
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    proxy_vars = (
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
    )
    for name in proxy_vars:
        monkeypatch.delenv(name, raising=False)

    # 1. Verify an HTTPS request with only ALL_PROXY sends CONNECT to the proxy instead of going direct.
    connect_lines: list[bytes] = []
    connect_srv = socket.socket()
    connect_srv.bind(("127.0.0.1", 0))
    connect_srv.listen(2)
    connect_port = connect_srv.getsockname()[1]

    def accept_connect() -> None:
        conn, _ = connect_srv.accept()
        try:
            connect_lines.append(conn.recv(4096))
            conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
        finally:
            conn.close()

    t_connect = threading.Thread(target=accept_connect, daemon=True)
    t_connect.start()
    monkeypatch.setenv(env_key, f"http://127.0.0.1:{connect_port}")
    try:
        remote = Client("ghp_SECRET", "https://api.github.com/graphql", sleep=lambda _s: None, max_attempts=1)
        assert remote._uses_proxy() is True
        with pytest.raises(ApiError, match="could not reach GitHub"):
            remote.execute(META, VARS)
    finally:
        t_connect.join(timeout=5)
        connect_srv.close()
    assert connect_lines and connect_lines[0].startswith(b"CONNECT api.github.com:443 HTTP/1.1")

    monkeypatch.setenv("NO_PROXY", "api.github.com")
    assert remote._uses_proxy() is False
    monkeypatch.delenv("NO_PROXY", raising=False)

    # 2. Verify an HTTP loopback query with only ALL_PROXY hits the proxy server and skips the direct pool.
    proxied_targets: list[str] = []

    class ProxyHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            proxied_targets.append(self.path)
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            body = json.dumps({"data": {"organization": {"projectV2": {"title": "ViaProxy"}}}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    proxy_srv = ThreadingHTTPServer(("127.0.0.1", 0), ProxyHandler)
    t_proxy = threading.Thread(target=proxy_srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    t_proxy.start()
    monkeypatch.setenv(env_key, f"http://127.0.0.1:{proxy_srv.server_address[1]}")
    try:
        # Unreachable target port proves the request was answered by the proxy, not directly.
        with Client("t", "http://127.0.0.1:9/graphql", sleep=lambda _s: None, max_attempts=1) as c:
            assert c._uses_proxy() is True

            def fail_if_pooled(_payload: bytes) -> Any:
                raise AssertionError("direct keep-alive pool must not bypass ALL_PROXY")

            monkeypatch.setattr(c, "_post_pooled", fail_if_pooled)
            assert c.execute(META, VARS)["organization"]["projectV2"]["title"] == "ViaProxy"
            assert len(c._pool) == 0
            assert proxied_targets == ["http://127.0.0.1:9/graphql"]

            monkeypatch.setenv("NO_PROXY", "127.0.0.1")
            assert c._uses_proxy() is False
    finally:
        proxy_srv.shutdown()
        proxy_srv.server_close()
        t_proxy.join(timeout=5)


@pytest.mark.parametrize(
    "bad_proxy",
    [
        "socks5://user:supersecret@127.0.0.1:1080",
        "socks5h://127.0.0.1:1080",
        "https://proxy.example:8443",
        "ftp://proxy.example:21",
        "http://proxy.example:badport",
        "http://",
        "http://proxy.example:8080\r\nX-Bad: 1",
    ],
)
def test_unsupported_or_malformed_all_proxy_fails_closed_without_leaking_credentials(
    monkeypatch: pytest.MonkeyPatch, bad_proxy: str
) -> None:
    """Unsupported proxy schemes (like socks5) must fail closed with ConfigError, never connect direct."""
    for name in (
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ALL_PROXY", bad_proxy)
    c = Client("ghp_SECRET", "https://api.github.com/graphql", sleep=lambda _s: None, max_attempts=1)
    with pytest.raises(ConfigError) as caught:
        c.execute(META, VARS)
    assert "supersecret" not in str(caught.value)
    assert "ghp_SECRET" not in str(caught.value)
