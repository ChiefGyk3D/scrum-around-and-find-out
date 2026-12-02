"""Strict configuration and pure review-tier policy decisions."""

import json
import re
from datetime import datetime
from pathlib import Path

from safo.modes.handoff import Entry, newest_report
from safo.schema import ConfigError, _safe_load


def load_config(path):
    path = Path(path)
    try:
        data = _safe_load(path.read_text(encoding="utf-8"), str(path))
    except (OSError, UnicodeError) as error:
        raise ConfigError(f"{path}: cannot read review-tier configuration") from error
    if not isinstance(data, dict) or set(data) - {"tiers", "root_level", "override", "sealed_models"}:
        raise ConfigError("invalid review-tier configuration")
    for section, keys in (
        ("tiers", {"order", "accepted_for_root"}),
        ("root_level", {"repos", "paths"}),
        ("override", {"prefix", "owner_logins"}),
    ):
        if not isinstance(data.get(section), dict) or set(data[section]) != keys:
            raise ConfigError(f"invalid review-tier {section}")
    for section, keys in (
        ("tiers", ("order", "accepted_for_root")),
        ("root_level", ("repos", "paths")),
        ("override", ("owner_logins",)),
    ):
        for key in keys:
            value = data[section][key]
            if not isinstance(value, list) or any(not isinstance(item, str) or not item for item in value):
                raise ConfigError(f"invalid review-tier {section}.{key}")
    if not isinstance(data["override"]["prefix"], str) or not re.fullmatch(
        r"[A-Za-z][A-Za-z0-9_-]*", data["override"]["prefix"]
    ):
        raise ConfigError("invalid review-tier override prefix")
    if "sealed_models" in data and (
        not isinstance(data["sealed_models"], list)
        or any(not isinstance(x, str) or not x for x in data["sealed_models"])
    ):
        raise ConfigError("invalid review-tier sealed_models")
    if not set(data["tiers"]["accepted_for_root"]) <= set(data["tiers"]["order"]):
        raise ConfigError("accepted review tiers must be in the order")
    return data


def decide(entries, pin, config, comments, repo, number, *, models=(), commit_oids=()):
    """Return an allow decision and a fixed, safe reason; comments contain login and visible text."""
    prefix = re.escape(config["override"]["prefix"])
    pattern = re.compile(
        rf"{prefix} review-tier ([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)#([1-9][0-9]*) "
        r'head=([0-9a-f]{40}) "([^"\r\n]+)" at=(\S+)'
    )
    for login, text in comments:
        if login.casefold() not in {x.casefold() for x in config["override"]["owner_logins"]}:
            continue
        for line in text.splitlines():
            match = pattern.fullmatch(line)
            if (
                not match
                or match.group(1).casefold() != repo.casefold()
                or int(match.group(2)) != number
                or match.group(3) != pin
            ):
                continue
            try:
                timestamp = datetime.fromisoformat(match.group(5).replace("Z", "+00:00"))
            except ValueError:
                continue
            if timestamp.utcoffset() is not None and timestamp.utcoffset().total_seconds() == 0:
                return True, "review-tier owner override"
    if not entries or len(set(entries)) != 1:
        return False, "review-tier report missing or ambiguous"
    _, head, _, tier = entries[0]
    if not head or not re.fullmatch(r"[0-9a-f]{7,40}", head) or not pin.startswith(head):
        return False, "review-tier report head does not match"
    if len(head) < 40 and (not commit_oids or {oid for oid in commit_oids if oid.startswith(head)} != {pin}):
        return False, "review-tier short head is not uniquely resolved"
    if tier not in config["tiers"]["order"] or tier not in config["tiers"]["accepted_for_root"]:
        return False, "review-tier is not accepted"
    if "sealed_models" in config and (len(models) != 1 or models[0] not in config["sealed_models"]):
        return False, "review-tier model is not accepted"
    return True, "review-tier accepted"


COMMENTS_QUERY = """query($owner: String!, $name: String!, $number: Int!, $endCursor: String) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $number) {
      comments(first: 100, after: $endCursor) {
        pageInfo { hasNextPage endCursor }
        nodes { author { login } authorAssociation createdAt lastEditedAt isMinimized bodyHTML body }
      }
    }
  }
}"""


class ReviewTierError(Exception):
    """The review inputs could not be read safely."""


def fetch_inputs(run_gh, repo: str, number: int) -> tuple[list[Entry], list[tuple[str, str]]]:
    try:
        owner, name = repo.split("/", 1)
        code, stdout, _ = run_gh(
            [
                "api",
                "graphql",
                "--paginate",
                "-f",
                f"query={COMMENTS_QUERY}",
                "-F",
                f"owner={owner}",
                "-F",
                f"name={name}",
                "-F",
                f"number={number}",
                "--jq",
                ".data.repository.pullRequest.comments.nodes[]",
            ]
        )
        if code:
            raise ValueError("gh failed")
        nodes = [json.loads(line) for line in stdout.splitlines()]
        if any(not isinstance(node, dict) for node in nodes):
            raise ValueError("invalid node")
        report = newest_report(nodes, ("reviewer", "adversarial-reviewer"))
        comments = []
        for node in nodes:
            author = node.get("author")
            login = author.get("login", "") if isinstance(author, dict) else ""
            body = node.get("body")
            if not isinstance(login, str) or not isinstance(body, str):
                raise ValueError("invalid comment")
            comments.append((login, body))
        return (report[1] if report else []), comments
    except Exception as error:
        raise ReviewTierError("cannot read review reports") from error
