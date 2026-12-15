"""Strict configuration and pure review-tier policy decisions."""

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

from safo.modes.handoff import TRUSTED, Entry, newest_report, report_lines
from safo.schema import ConfigError, _safe_load

ACCEPTED_VERDICTS = frozenset({"SHIP", "APPROVE"})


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
    for repo in data["root_level"]["repos"]:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
            raise ConfigError("invalid review-tier root_level.repos")
    for path in data["root_level"]["paths"]:
        parts = path.removesuffix("/").split("/")
        if any(part in ("", ".", "..") or not re.fullmatch(r"[A-Za-z0-9_.@+-]+", part) for part in parts):
            raise ConfigError("invalid review-tier root_level.paths")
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


def decide(
    entries,
    pin,
    config,
    comments,
    repo,
    number,
    *,
    models=(),
    commit_oids=(),
    now=None,
    report_time=None,
    head_time=None,
):
    """Return an allow decision and a fixed, safe reason; comments contain login and visible text."""
    now = now if now is not None else datetime.now(UTC)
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
            if (
                timestamp.utcoffset() is not None
                and timestamp.utcoffset().total_seconds() == 0
                and timestamp <= now + timedelta(minutes=5)
            ):
                return True, "review-tier owner override"
    if not entries or len(set(entries)) != 1:
        return False, "review-tier report missing or ambiguous"
    role, head, verdict, tier = entries[0]
    if not head or not re.fullmatch(r"[0-9a-f]{7,40}", head) or not pin.startswith(head):
        return False, "review-tier report head does not match"
    if len(head) < 40 and (not commit_oids or {oid for oid in commit_oids if oid.startswith(head)} != {pin}):
        return False, "review-tier short head is not uniquely resolved"
    try:
        if parse_utc(report_time) < parse_utc(head_time):
            raise ValueError("report predates head")
    except (TypeError, ValueError, OverflowError):
        return False, "review-tier report predates the pinned head"
    if role not in ("reviewer", "adversarial-reviewer") or verdict not in ACCEPTED_VERDICTS:
        return False, "review-tier report verdict is not a pass"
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
        nodes { author { login } authorAssociation createdAt lastEditedAt isMinimized bodyHTML }
      }
    }
  }
}"""


class ReviewTierError(Exception):
    """The review inputs could not be read safely."""


def parse_utc(value):
    if not isinstance(value, str):
        raise ValueError("invalid timestamp")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.utcoffset() is None or parsed.utcoffset() != timedelta(0):
        raise ValueError("timestamp must be UTC")
    return parsed.astimezone(UTC)


def fetch_inputs(run_gh, repo: str, number: int) -> tuple[list[Entry], list[tuple[str, str]], str | None]:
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
        nodes = [json.loads(line) for line in bounded_lines(stdout)]
        if any(not isinstance(node, dict) for node in nodes):
            raise ValueError("invalid node")
        if any(
            node["authorAssociation"] in TRUSTED and (node["lastEditedAt"] is not None or node["isMinimized"])
            for node in nodes
        ):
            raise ValueError("tainted report")
        visible = [node for node in nodes if node["lastEditedAt"] is None and node["isMinimized"] is False]
        report = newest_report(visible, ("reviewer", "adversarial-reviewer"))
        comments = []
        for node in nodes:
            author = node.get("author")
            login = author.get("login", "") if isinstance(author, dict) else ""
            if not isinstance(login, str):
                raise ValueError("invalid comment")
            if node["isMinimized"] or node["lastEditedAt"] is not None:
                continue
            comments.append((login, "\n".join(report_lines(node["bodyHTML"]))))
        return (report[1] if report else []), comments, (report[0] if report else None)
    except Exception as error:
        raise ReviewTierError("cannot read review reports") from error


def bounded_lines(stdout: str) -> list[str]:
    if len(stdout.encode("utf-8")) > 8_000_000:
        raise ValueError("output too large")
    lines = stdout.splitlines()
    if len(lines) > 5_000:
        raise ValueError("too many lines")
    return lines


def fetch_commit_oids(run_gh, repo: str, number: int) -> list[str]:
    try:
        code, stdout, _ = run_gh(["api", f"repos/{repo}/pulls/{number}/commits", "--paginate", "--jq", ".[].sha"])
        if code:
            raise ValueError("gh failed")
        lines = bounded_lines(stdout)
        if any(not re.fullmatch(r"[0-9a-f]{40}", line) for line in lines):
            raise ValueError("invalid commit sha")
        return lines
    except Exception as error:
        raise ReviewTierError("cannot read pull request commits") from error


HEAD_TIME_QUERY = """query($owner: String!, $name: String!, $number: Int!) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $number) {
      timelineItems(last: 100, itemTypes: [HEAD_REF_FORCE_PUSHED_EVENT, HEAD_REF_RESTORED_EVENT]) {
        nodes { __typename ... on HeadRefForcePushedEvent { createdAt } ... on HeadRefRestoredEvent { createdAt } }
        pageInfo { hasPreviousPage }
      }
    }
  }
}"""


def fetch_head_time(run_gh, repo: str, number: int, pin: str) -> str:
    try:
        owner, name = repo.split("/", 1)
        code, stdout, _ = run_gh(
            [
                "api",
                "graphql",
                "-f",
                f"query={HEAD_TIME_QUERY}",
                "-F",
                f"owner={owner}",
                "-F",
                f"name={name}",
                "-F",
                f"number={number}",
            ]
        )
        if code:
            raise ValueError("gh failed")
        bounded_lines(stdout)
        repository = json.loads(stdout)["data"]["repository"]
        timeline = repository["pullRequest"]["timelineItems"]
        events = timeline["nodes"]
        if timeline["pageInfo"]["hasPreviousPage"] is not False:
            raise ValueError("incomplete head timeline")
        if not isinstance(events, list) or len(events) > 100:
            raise ValueError("invalid head timeline")
        pushes = [parse_utc(node["createdAt"]) for node in events]
        latest = max(pushes, default=None)
        code, stdout, _ = run_gh(
            [
                "api",
                f"repos/{repo}/actions/runs?head_sha={pin}&event=pull_request&per_page=100",
                "--jq",
                "(.total_count | tostring), (.workflow_runs[] | "
                f"select([.pull_requests[]?.number] | index({number})) | .created_at)",
            ]
        )
        if code:
            raise ValueError("gh failed")
        lines = bounded_lines(stdout)
        if not lines or not re.fullmatch(r"[0-9]+", lines[0]) or int(lines[0]) > 100:
            raise ValueError("incomplete workflow runs")
        runs = [parse_utc(line) for line in lines[1:]]
        earliest = min(run for run in runs if latest is None or run >= latest - timedelta(seconds=60))
        return max(earliest, latest).isoformat() if latest is not None else earliest.isoformat()
    except Exception as error:
        raise ReviewTierError("cannot read head time") from error
