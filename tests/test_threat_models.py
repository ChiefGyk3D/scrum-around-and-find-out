# SPDX-License-Identifier: Apache-2.0
"""Validate the Tier-2 Podman OWASP Threat Dragon v2 threat model and companion docs (#1227)."""

from __future__ import annotations

import json
import re
from itertools import pairwise
from pathlib import Path
from typing import Any

import pytest

from privacy import THREAT_DRAGON_DOCS, THREAT_DRAGON_NAMES, findings
from safo.bounded import MAX_BYTES, DuplicateKeyError
from safo.bounded import loads as bounded_loads

ROOT = Path(__file__).parent.parent
MODEL = ROOT / "docs" / "threat-models" / "podman-worker-isolation.json"
THREAT_DOC = ROOT / "docs" / "podman-threat-model.md"
ARCH_DOC = ROOT / "docs" / "podman-stage2-architecture.md"
ISOLATION_DOC = ROOT / "docs" / "podman-isolation.md"

VALID_STATUSES = frozenset({"Open", "Mitigated", "NotApplicable"})
VALID_SEVERITIES = frozenset({"Low", "Medium", "High", "Critical"})
VALID_STRIDE_TYPES = frozenset(
    {
        "Spoofing",
        "Tampering",
        "Repudiation",
        "Information disclosure",
        "Denial of service",
        "Elevation of privilege",
    }
)
SHAPE_TO_TM_TYPE: dict[str, str] = {
    "trust-boundary-box": "tm.BoundaryBox",
    "actor": "tm.Actor",
    "process": "tm.Process",
    "store": "tm.Store",
    "flow": "tm.Flow",
}
REQUIRED_TOPICS = ("prompt injection", "data leakage", "tool abuse")
REQUIRED_COMPONENTS = (
    "Host Workstation Runner",
    "Host Auth and Egress Broker",
    "Rootless Podman Worker Container",
    "Bind-Mounted Git Worktree",
    "/etc/safo Immutable Policy Store",
    "safo-audit-chain Append-Only Ledger",
    "Remote Model APIs and BladeRunner",
)
ATTACK_RE = re.compile(r"\bATT&CK:\s*T\d{4}(?:\.\d{3})?(?:,\s*T\d{4}(?:\.\d{3})?)*\b")
ATLAS_RE = re.compile(r"\bATLAS:\s*AML\.T\d{4}(?:\.\d{3})?(?:,\s*AML\.T\d{4}(?:\.\d{3})?)*\b")
CIA_RE = re.compile(
    r"\bCIA:\s*(?:Confidentiality|Integrity|Availability)(?:,\s*(?:Confidentiality|Integrity|Availability))*\b"
)
NODE_SHAPES = ("actor", "process", "store")


def load_model(text: str | None = None) -> dict[str, Any]:
    raw = MODEL.read_text(encoding="utf-8") if text is None else text
    loaded = bounded_loads(raw.encode("utf-8"), MAX_BYTES)
    if not isinstance(loaded, dict):
        raise ValueError("Threat Dragon model root must be a JSON object")
    return loaded


def cells_of(model: dict[str, Any]) -> list[dict[str, Any]]:
    return [cell for diagram in model["detail"]["diagrams"] for cell in diagram["cells"]]


def threats_of(model: dict[str, Any]) -> list[dict[str, Any]]:
    return [threat for cell in cells_of(model) for threat in (cell.get("data", {}).get("threats") or [])]


def validate_schema(model: dict[str, Any]) -> list[str]:
    """Validate OWASP Threat Dragon v2 structure, STRIDE/CIA/ATT&CK/ATLAS metadata, and flow integrity."""
    problems: list[str] = []
    if not isinstance(model, dict):
        return ["model root is not an object"]
    version = model.get("version")
    if not isinstance(version, str) or not version.startswith("2."):
        problems.append(f"version must start with '2.', got {version!r}")
    summary = model.get("summary")
    if not isinstance(summary, dict):
        problems.append("missing summary object")
    else:
        for field in ("title", "owner", "description"):
            if not isinstance(summary.get(field), str) or not summary[field].strip():
                problems.append(f"summary.{field} is missing or empty")
    detail = model.get("detail")
    if not isinstance(detail, dict):
        return [*problems, "missing detail object"]
    diagrams = detail.get("diagrams")
    if not isinstance(diagrams, list) or not diagrams:
        return [*problems, "detail.diagrams is missing or empty"]
    if type(detail.get("diagramTop")) is not int or detail["diagramTop"] < len(diagrams):
        problems.append("detail.diagramTop is missing or below diagram count")

    all_ids: set[str] = set()
    threat_numbers: list[int] = []
    boundaries = 0
    flows = 0
    component_names: set[str] = set()
    all_threats: list[dict[str, Any]] = []

    for diagram in diagrams:
        if not isinstance(diagram, dict):
            problems.append("diagram entry is not an object")
            continue
        if diagram.get("diagramType") != "STRIDE":
            problems.append(f"diagram {diagram.get('title')!r} must have diagramType 'STRIDE'")
        if not isinstance(diagram.get("title"), str) or not diagram["title"].strip():
            problems.append("diagram missing title")
        if type(diagram.get("id")) is not int:
            problems.append("diagram missing integer id")
        thumb = diagram.get("thumbnail")
        if not isinstance(thumb, str) or not thumb.strip():
            problems.append(f"diagram {diagram.get('title')!r} missing required thumbnail")
        diag_version = diagram.get("version")
        if not isinstance(diag_version, str) or not diag_version.startswith("2."):
            problems.append(f"diagram {diagram.get('title')!r} version must start with '2.', got {diag_version!r}")
        cells = diagram.get("cells")
        if not isinstance(cells, list) or not cells:
            problems.append("diagram has no cells")
            continue
        diagram_cell_ids = {c["id"] for c in cells if isinstance(c, dict) and isinstance(c.get("id"), str)}
        for cell in cells:
            if not isinstance(cell, dict):
                problems.append("cell is not an object")
                continue
            cid = cell.get("id")
            if not isinstance(cid, str) or not cid:
                problems.append("cell missing string id")
                continue
            if cid in all_ids:
                problems.append(f"duplicate id {cid!r}")
            all_ids.add(cid)
            shape = cell.get("shape")
            if shape not in SHAPE_TO_TM_TYPE:
                problems.append(f"cell {cid!r} has unsupported shape {shape!r}")
                continue
            data = cell.get("data")
            if not isinstance(data, dict):
                problems.append(f"cell {cid!r} missing data object")
                continue
            expected_tm_type = SHAPE_TO_TM_TYPE[shape]
            if data.get("type") != expected_tm_type:
                problems.append(f"cell {cid!r} data.type must be {expected_tm_type!r}, got {data.get('type')!r}")
            name = data.get("name")
            if not isinstance(name, str) or not name.strip():
                problems.append(f"cell {cid!r} missing data.name")
            else:
                component_names.add(name)
            if shape == "trust-boundary-box":
                boundaries += 1
            if shape == "flow":
                flows += 1
                for end in ("source", "target"):
                    ref = cell.get(end)
                    target = ref.get("cell") if isinstance(ref, dict) else None
                    if not isinstance(target, str) or target not in diagram_cell_ids:
                        problems.append(f"flow {cid!r} {end} {target!r} is not a valid cell")
            cell_threats = data.get("threats")
            if not isinstance(cell_threats, list):
                problems.append(f"cell {cid!r} data.threats must be a list")
                continue
            has_open = any(isinstance(t, dict) and t.get("status") == "Open" for t in cell_threats)
            if data.get("hasOpenThreats") is not has_open:
                problems.append(f"cell {cid!r} hasOpenThreats does not match open threat state")
            for threat in cell_threats:
                if not isinstance(threat, dict):
                    problems.append(f"cell {cid!r} contains non-object threat")
                    continue
                all_threats.append(threat)
                tid = threat.get("id")
                if not isinstance(tid, str) or not tid:
                    problems.append(f"cell {cid!r} threat missing string id")
                elif tid in all_ids:
                    problems.append(f"duplicate id {tid!r}")
                else:
                    all_ids.add(tid)
                num = threat.get("number")
                if type(num) is not int or num < 1:
                    problems.append(f"threat {tid!r} missing positive integer number")
                else:
                    threat_numbers.append(num)
                for field in ("title", "description", "mitigation"):
                    val = threat.get(field)
                    if not isinstance(val, str) or not val.strip():
                        problems.append(f"threat {tid!r} missing or empty {field}")
                if threat.get("status") not in VALID_STATUSES:
                    problems.append(f"threat {tid!r} has invalid status {threat.get('status')!r}")
                if threat.get("severity") not in VALID_SEVERITIES:
                    problems.append(f"threat {tid!r} has invalid severity {threat.get('severity')!r}")
                if threat.get("type") not in VALID_STRIDE_TYPES:
                    problems.append(f"threat {tid!r} has invalid STRIDE type {threat.get('type')!r}")
                if threat.get("modelType") != "STRIDE":
                    problems.append(f"threat {tid!r} modelType must be 'STRIDE'")
                desc = str(threat.get("description", ""))
                mit = str(threat.get("mitigation", ""))
                if not CIA_RE.search(desc):
                    problems.append(f"threat {tid!r} missing CIA triad mapping")
                if not ATTACK_RE.search(desc):
                    problems.append(f"threat {tid!r} missing MITRE ATT&CK technique ID")
                if not ATLAS_RE.search(desc):
                    problems.append(f"threat {tid!r} missing MITRE ATLAS technique ID")
                if "Verification:" not in mit:
                    problems.append(f"threat {tid!r} missing verification hook in mitigation")

    if boundaries < 2:
        problems.append("model must define at least two trust boundaries")
    if flows < 1:
        problems.append("model has no data flows")
    if len(all_threats) < 10:
        problems.append("model must define at least 10 threats")
    if len(threat_numbers) != len(set(threat_numbers)):
        problems.append("threat numbers are not unique")
    threat_top = detail.get("threatTop")
    if type(threat_top) is not int or (threat_numbers and threat_top < max(threat_numbers)):
        problems.append("detail.threatTop is missing or below max threat number")

    for required in REQUIRED_COMPONENTS:
        if required not in component_names:
            problems.append(f"missing required component {required!r}")

    corpus = " ".join(
        f"{t.get('title', '')} {t.get('type', '')} {t.get('description', '')} {t.get('mitigation', '')}".lower()
        for t in all_threats
    )
    for topic in REQUIRED_TOPICS:
        if topic not in corpus:
            problems.append(f"required topic {topic!r} not covered")

    covered_stride = {t.get("type") for t in all_threats}
    missing_stride = sorted(VALID_STRIDE_TYPES - covered_stride)
    if missing_stride:
        problems.append(f"missing STRIDE categories: {missing_stride}")

    return problems


def _box(cell: dict[str, Any]) -> tuple[float, float, float, float]:
    x, y = cell["position"]["x"], cell["position"]["y"]
    return (x, y, x + cell["size"]["width"], y + cell["size"]["height"])


def _anchor(cell: dict[str, Any], end: dict[str, Any]) -> tuple[float, float]:
    x0, y0, x1, y1 = _box(cell)
    args = end.get("anchor", {}).get("args", {})
    return ((x0 + x1) / 2 + args.get("dx", 0), (y0 + y1) / 2 + args.get("dy", 0))


def _overlap(a: tuple[float, float, float, float], b: tuple[float, float, float, float]) -> bool:
    return a[0] < b[2] and b[0] < a[2] and a[1] < b[3] and b[1] < a[3]


def layout_problems(model: dict[str, Any], margin: int = 20) -> list[str]:
    """Every node sits inside one boundary with margin, nothing overlaps, flows are orthogonal and clear of nodes."""
    cells = model["detail"]["diagrams"][0]["cells"]
    by_id = {c["id"]: c for c in cells}
    nodes = [c for c in cells if c["shape"] in NODE_SHAPES]
    boundaries = [c for c in cells if c["shape"] == "trust-boundary-box"]
    problems: list[str] = []
    if not nodes or not boundaries:
        return ["no nodes or no boundaries collected"]
    for node in nodes:
        nb = _box(node)
        touched = [b["id"] for b in boundaries if _overlap(nb, _box(b))]
        inside = [
            b["id"]
            for b in boundaries
            if _box(b)[0] + margin <= nb[0]
            and _box(b)[1] + margin <= nb[1]
            and nb[2] <= _box(b)[2] - margin
            and nb[3] <= _box(b)[3] - margin
        ]
        if len(touched) != 1:
            problems.append(f"{node['id']} touches boundaries {touched}")
        elif touched != inside:
            problems.append(f"{node['id']} is not inside {touched} with margin {margin}")
    for idx, left in enumerate(nodes):
        for right in nodes[idx + 1 :]:
            if _overlap(_box(left), _box(right)):
                problems.append(f"{left['id']} overlaps {right['id']}")
    for idx, left in enumerate(boundaries):
        for right in boundaries[idx + 1 :]:
            if _overlap(_box(left), _box(right)):
                problems.append(f"boundary {left['id']} overlaps {right['id']}")
    for flow in (c for c in cells if c["shape"] == "flow"):
        src, dst = by_id[flow["source"]["cell"]], by_id[flow["target"]["cell"]]
        pts = (
            [_anchor(src, flow["source"])]
            + [(v["x"], v["y"]) for v in flow.get("vertices", [])]
            + [_anchor(dst, flow["target"])]
        )
        for p, q in pairwise(pts):
            if p[0] != q[0] and p[1] != q[1]:
                problems.append(f"{flow['id']} has slanted leg {p}->{q}")
            seg = (min(p[0], q[0]), min(p[1], q[1]), max(p[0], q[0]), max(p[1], q[1]))
            for node in nodes:
                if node["id"] in (src["id"], dst["id"]):
                    continue
                nx0, ny0, nx1, ny1 = _box(node)
                if seg[0] < nx1 and nx0 < seg[2] and seg[1] < ny1 and ny0 < seg[3]:
                    problems.append(f"{flow['id']} passes through {node['id']}")
    return problems


def test_podman_threat_model_schema_is_valid() -> None:
    model = load_model()
    assert validate_schema(model) == []
    assert layout_problems(model) == []


def test_podman_threat_model_validator_bites() -> None:
    base = load_model()

    broken = json.loads(json.dumps(base))
    broken["version"] = "1.6.0"
    assert any("version" in p for p in validate_schema(broken))

    broken = json.loads(json.dumps(base))
    threats_of(broken)[0]["type"] = "InvalidStride"
    assert any("invalid STRIDE type" in p for p in validate_schema(broken))

    broken = json.loads(json.dumps(base))
    threats_of(broken)[0]["mitigation"] = "   "
    assert any("missing or empty mitigation" in p for p in validate_schema(broken))

    broken = json.loads(json.dumps(base))
    threats_of(broken)[0]["description"] = "Rank 1. CIA: Integrity. ATT&CK: T1059."
    assert any("MITRE ATLAS" in p for p in validate_schema(broken))

    broken = json.loads(json.dumps(base))
    flow = next(c for c in cells_of(broken) if c["shape"] == "flow")
    flow["target"]["cell"] = "missing-cell"
    assert any("not a valid cell" in p for p in validate_schema(broken))

    broken = json.loads(json.dumps(base))
    node = next(c for c in cells_of(broken) if c["id"] == "p-worker")
    node["data"]["type"] = "tm.Store"
    assert any("data.type must be 'tm.Process'" in p for p in validate_schema(broken))

    broken = json.loads(json.dumps(base))
    broken["detail"]["diagrams"][0].pop("thumbnail", None)
    assert any("missing required thumbnail" in p for p in validate_schema(broken))

    broken = json.loads(json.dumps(base))
    broken["detail"]["diagrams"][0]["version"] = "1.6.0"
    assert any("version must start with '2.'" in p for p in validate_schema(broken))

    with pytest.raises(DuplicateKeyError):
        load_model('{"version": "1.0", "version": "2.6.2"}')
    with pytest.raises(ValueError, match="nonfinite"):
        load_model('{"version": "2.6.2", "detail": {"threatTop": NaN}}')


def test_companion_markdown_matches_json_model_and_existing_tests() -> None:
    model = load_model()
    doc = THREAT_DOC.read_text(encoding="utf-8")

    json_threats = {t["id"].removeprefix("t-").upper(): t for t in threats_of(model)}
    doc_headings = re.findall(r"^### (P\d+): (.+)$", doc, re.MULTILINE)
    register_rows = re.findall(
        r"^\| (\d+) \| (P\d+) \| .*? \| (Critical|High|Medium|Low) \| .*? \| (Open|Mitigated) \| ",
        doc,
        re.MULTILINE,
    )

    assert sorted(rid for rid, _ in doc_headings) == sorted(json_threats)
    assert sorted(rid for _, rid, _, _ in register_rows) == sorted(json_threats)
    assert [int(rank) for rank, _, _, _ in register_rows] == list(range(1, len(json_threats) + 1))

    for rid, title in doc_headings:
        assert json_threats[rid]["title"] == f"{rid}: {title}"
    for rank_str, rid, impact, status in register_rows:
        threat = json_threats[rid]
        assert f"Rank {rank_str}." in threat["description"]
        assert threat["severity"] == impact
        assert threat["status"] == status

    # Every concrete tests/test_*.py file referenced as an existing check must exist on disk.
    referenced_tests = set(re.findall(r"tests/(test_[a-z0-9_]+)\.py", doc))
    assert len(referenced_tests) >= 8
    missing = [name for name in sorted(referenced_tests) if not (ROOT / "tests" / f"{name}.py").exists()]
    assert missing == []


@pytest.mark.parametrize("path", [MODEL, THREAT_DOC, ARCH_DOC, ISOLATION_DOC])
def test_no_em_dashes_or_private_data(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert "\u2014" not in text, f"{path.relative_to(ROOT)} contains an em dash"
    rel = path.relative_to(ROOT).as_posix()
    assert findings(text, rel) == [], f"{rel}: privacy findings detected"


def test_threat_dragon_type_tokens_are_file_scoped() -> None:
    expected_docs = ("docs/threat-models/podman-worker-isolation.json",)
    expected_names = {"tm.actor", "tm.process", "tm.store", "tm.boundarybox", "tm.flow"}
    assert expected_docs == THREAT_DRAGON_DOCS
    assert expected_names == THREAT_DRAGON_NAMES
    doc = expected_docs[0]
    for canonical in ("tm.Actor", "tm.Process", "tm.Store", "tm.BoundaryBox", "tm.Flow"):
        exact_line = f'              "type": "{canonical}",'
        assert findings(exact_line, doc) == []
        assert any(h.startswith("hostname:") for h in findings(exact_line, "docs/home.md"))
        # Same token inside free text or another key MUST still be flagged even inside the Threat Dragon JSON.
        assert any(h.startswith("hostname:") for h in findings(f'              "note": "{canonical.lower()}",', doc))
        assert any(
            h.startswith("hostname:") for h in findings(f'              "description": "connect to {canonical}",', doc)
        )
    thumb_line = '        "thumbnail": "./public/content/images/thumbnail.stride.jpg",'
    assert findings(thumb_line, doc) == []
    assert any(h.startswith("hostname:") for h in findings(thumb_line, "docs/home.md"))
    assert any(h.startswith("hostname:") for h in findings('        "note": "thumbnail.stride.jpg",', doc))


def test_docs_and_wiki_links_include_stage2a_deliverables() -> None:
    isolation = ISOLATION_DOC.read_text(encoding="utf-8")
    sidebar = (ROOT / "docs" / "_sidebar.md").read_text(encoding="utf-8")
    home = (ROOT / "docs" / "home.md").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    assert "podman-threat-model.md" in isolation
    assert "podman-stage2-architecture.md" in isolation
    assert "podman-threat-model.md" in sidebar
    assert "podman-stage2-architecture.md" in sidebar
    assert "podman-threat-model.md" in home
    assert "podman-stage2-architecture.md" in home
    assert "docs/threat-models/podman-worker-isolation.json" in readme
    assert "Podman-threat-model" in readme
    assert "Podman-stage2-architecture" in readme
