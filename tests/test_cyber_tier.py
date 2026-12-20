# SPDX-License-Identifier: Apache-2.0
"""The cyber tier is for security work and its reports only (#721): one set of classes, enforced at config load, in the
routing resolver, in the Codex command builder and in the pace route. Hostile configs must be refused by class name
without echoing the config."""

from __future__ import annotations

import copy
import dataclasses
from pathlib import Path
from typing import Any

import pytest

from agentsdata import agents_dict
from safo import agentpolicy, codexrun, pace
from safo.agentsfile import AgentsFile, parse_agents
from safo.cyber_tier import (
    CYBER_CLASSES,
    CyberTierError,
    may_use_cyber_tier,
    names_cyber_tier,
    refuse_env_override,
)
from safo.errors import ConfigError
from safo.routing import recommend

SECURITY = sorted(CYBER_CLASSES)
NOT_SECURITY = [
    "implementer",
    "review",
    "copy",
    "docs",
    "draft",
    "voice",
    "summary",
    "design",
    "prose-in-voice",
    "public-copy",
    "technical-docs",
    "security-sensitive-code",  # writing security code is implementation, not security review
    "security-sensitive-design",
    "threat-model",
    "",
    "Security",  # not an exact match: fails closed
    "security ",
    "unknown-new-class",
]
HIDDEN = [
    "gpt-daybreak-blue-latest",
    "GPT-DAYBREAK-BLUE-LATEST",
    "  gpt-daybreak-blue-latest  ",
    "daybreak_blue",
    "day" + chr(0x200B) + "break",  # zero-width space inside
    "".join(chr(ord(c) + 0xFEE0) for c in "daybreak"),  # fullwidth letters
    "--cyber-access-program",
    "Cyber Access Program",
]


def test_the_set_is_security_work_and_its_reports() -> None:
    assert {"security", "security-review", "adversarial-review"} <= CYBER_CLASSES
    assert {"security-report", "security-handoff", "security-remediation"} <= CYBER_CLASSES
    assert not CYBER_CLASSES & {"implementer", "review", "copy", "docs", "draft", "voice", "design", "summary"}


@pytest.mark.parametrize("cls", SECURITY)
def test_security_classes_may(cls: str) -> None:
    assert may_use_cyber_tier(cls)


@pytest.mark.parametrize("cls", NOT_SECURITY)
def test_every_other_class_may_not(cls: str) -> None:
    assert not may_use_cyber_tier(cls)


def test_a_new_class_defaults_to_not_allowed() -> None:
    assert not may_use_cyber_tier("brand-new-class-nobody-listed")
    assert not may_use_cyber_tier(None)  # hostile non-string input


@pytest.mark.parametrize("hidden", HIDDEN)
def test_detection_sees_hostile_spellings_in_nested_values(hidden: str) -> None:
    assert names_cyber_tier(hidden)
    assert names_cyber_tier({"a": [{"b": ("x", [hidden])}]})
    assert names_cyber_tier({hidden: 1})


def test_detection_does_not_flag_ordinary_text() -> None:
    assert not names_cyber_tier(["gpt-6.1-terra", {"model": "small-4b-agent"}, 3, None])


def test_detection_fails_closed_on_a_too_deep_value() -> None:
    deep: Any = "x"
    for _ in range(200):
        deep = [deep]
    assert names_cyber_tier(deep)


# -- config load ------------------------------------------------------------------------------------------------------


def with_shape_edit(shape: str, **edit: Any) -> dict[str, Any]:
    data = agents_dict()
    data["shapes"][shape].update(edit)
    return data


@pytest.mark.parametrize("hidden", HIDDEN)
def test_load_refuses_a_cyber_model_in_a_non_security_shape(hidden: str) -> None:
    for field in ("local", "fallback", "reviewer", "prefer", "extra-key"):
        data = with_shape_edit("technical-docs", **{field: [{"deep": [hidden]}]})
        with pytest.raises(ConfigError) as err:
            parse_agents(data)
        assert "technical-docs" in str(err.value)
        assert hidden.strip().lower() not in str(err.value).lower()
        assert "claude-sonnet" not in str(err.value)  # unrelated config is not echoed


def test_load_refuses_a_cyber_agent_used_by_a_non_security_shape() -> None:
    data = agents_dict()
    data["agents"]["codex"]["model"] = "gpt-daybreak-blue-latest"
    with pytest.raises(CyberTierError) as err:
        parse_agents(data)
    assert "research" in str(err.value) or "technical-docs" in str(err.value) or "shape" in str(err.value)


def test_load_refuses_an_alias_agent_name() -> None:
    data = agents_dict()
    data["agents"]["daybreak"] = copy.deepcopy(data["agents"]["codex"])
    data["shapes"]["technical-docs"]["fallback"] = ["daybreak"]
    with pytest.raises(CyberTierError, match="technical-docs"):
        parse_agents(data)


def test_load_refuses_a_cyber_agent_reachable_through_a_pace_list() -> None:
    data = agents_dict()
    data["agents"]["daybreak"] = copy.deepcopy(data["agents"]["codex"])
    data["agents"]["daybreak"]["model"] = "Daybreak_Blue"
    data["thresholds"].append({"agent": "codex", "meter": "five_hour", "above": 50, "then": "daybreak"})
    with pytest.raises(CyberTierError):
        parse_agents(data)


def test_load_allows_a_cyber_agent_for_security_shapes_only() -> None:
    data = agents_dict()
    data["agents"]["daybreak"] = copy.deepcopy(data["agents"]["codex-cyber"])
    data["agents"]["daybreak"]["model"] = "gpt-6-sol"
    data["shapes"]["adversarial-review"]["prefer"] = ["daybreak"]
    data["shapes"]["adversarial-review"]["reviewer"] = []
    data["shapes"]["adversarial-review"]["fallback"] = []
    doc = parse_agents(data)
    assert doc.agent("daybreak").model == "gpt-6-sol"
    assert recommend(doc, "adversarial-review", {}).agent == "daybreak"


@pytest.mark.parametrize("shape", ["security-report", "security-handoff", "security-remediation"])
def test_a_security_report_shape_resolves_to_the_cyber_tier_when_configured(shape: str) -> None:
    data = agents_dict()
    data["agents"]["daybreak"] = copy.deepcopy(data["agents"]["codex-cyber"])
    data["agents"]["daybreak"]["model"] = "gpt-6-sol"
    data["shapes"][shape] = {"description": "A report on a security review.", "prefer": ["daybreak"]}
    assert recommend(parse_agents(data), shape, {}).agent == "daybreak"
    data["shapes"]["docs-report"] = {"description": "A docs report.", "prefer": ["daybreak"]}
    with pytest.raises(CyberTierError, match="docs-report"):
        parse_agents(data)


def test_prose_that_mentions_the_cyber_tier_is_not_a_config_reference() -> None:
    data = agents_dict()
    data["shapes"]["technical-docs"]["note"] = "Adversarial work stays on the cyber program tier."
    parse_agents(data)  # no refusal: prose is not routing


def test_shipped_agents_file_loads() -> None:
    parse_agents(agents_dict())


# -- the resolver, including degraded mode ----------------------------------------------------------------------------


def bad_doc(shape: str = "technical-docs") -> AgentsFile:
    """A document that bypassed the loader: the resolver must still refuse."""
    doc = parse_agents(agents_dict())
    agents = tuple(
        dataclasses.replace(a, model="gpt-daybreak-blue-latest") if a.id == "codex" else a for a in doc.agents
    )
    return dataclasses.replace(doc, agents=agents)


@pytest.mark.parametrize("shape", ["research", "technical-docs", "prose-in-voice", "well-specified-code", "decision"])
def test_resolver_refuses_when_a_non_security_shape_reaches_a_cyber_agent(shape: str) -> None:
    doc = bad_doc()
    names_codex = "codex" in doc.shape(shape).chain or "codex" in doc.shape(shape).reviewer
    if not names_codex:
        pytest.skip("shape does not touch codex")
    with pytest.raises(CyberTierError):
        recommend(doc, shape, {})


def test_resolver_refuses_a_cyber_model_override_for_a_non_security_shape() -> None:
    doc = parse_agents(agents_dict())
    with pytest.raises(CyberTierError, match="technical-docs"):
        recommend(doc, "technical-docs", {}, model=" GPT-Daybreak-Blue-Latest ")


def test_degraded_mode_never_falls_through_to_the_cyber_tier() -> None:
    doc = parse_agents(agents_dict())
    busy = {"five_hour": 100.0, "weekly": 100.0, "monthly_percent": 100.0}
    for shape in doc.shapes:
        if may_use_cyber_tier(shape.name):
            continue
        r = recommend(doc, shape.name, busy)
        assert r.agent is None or "daybreak" not in (r.model or "").lower()
        assert not names_cyber_tier([r.agent, r.model, r.endpoint, r.fallback_chain, r.reviewer])


# -- the Codex command builder ----------------------------------------------------------------------------------------


CODEX_SECURITY = [c for c in SECURITY if c in codexrun.SPECS]


def test_codex_has_the_security_report_classes() -> None:
    assert {"security", "security-report", "security-handoff", "security-remediation"} <= set(CODEX_SECURITY)


@pytest.mark.parametrize("cls", CODEX_SECURITY)
def test_codex_security_classes_carry_the_cyber_tier(cls: str) -> None:
    argv = codexrun.build_argv("/bin/codex", cls, "/r", "/o")
    assert "--ephemeral" in argv
    assert argv[argv.index("-s") + 1] == "read-only"
    assert argv[argv.index("-m") + 1] == codexrun.DAYBREAK_MODEL
    assert argv[argv.index("--cyber-access-program") + 1] == codexrun.DAYBREAK_TIER


@pytest.mark.parametrize("cls", ["implementer", "review", "copy"])
def test_codex_other_classes_never_carry_it(cls: str) -> None:
    argv = codexrun.build_argv("/bin/codex", cls, "/r", "/o")
    assert "--cyber-access-program" not in argv and not names_cyber_tier(argv[argv.index("-m") + 1])


def test_codex_every_spec_is_in_the_table() -> None:
    assert set(codexrun.SPECS) == {"implementer", "review", "copy", "web"} | {
        c for c in CYBER_CLASSES if c in codexrun.SPECS
    }
    for cls, spec in codexrun.SPECS.items():
        assert bool(spec.tier) == may_use_cyber_tier(cls)


@pytest.mark.parametrize("cls", ["implementer", "review", "copy"])
def test_codex_refuses_a_non_security_class_given_the_tier(cls: str, monkeypatch: pytest.MonkeyPatch) -> None:
    spec = dataclasses.replace(codexrun.SPECS[cls], tier=codexrun.DAYBREAK_TIER)
    monkeypatch.setitem(codexrun.SPECS, cls, spec)
    with pytest.raises(codexrun.CodexRunError, match=cls):
        codexrun.build_argv("/bin/codex", cls, "/r", "/o")
    spec = dataclasses.replace(codexrun.SPECS[cls], tier="", model=" Daybreak-Blue ")
    monkeypatch.setitem(codexrun.SPECS, cls, spec)
    with pytest.raises(codexrun.CodexRunError, match=cls):
        codexrun.build_argv("/bin/codex", cls, "/r", "/o")


@pytest.mark.parametrize("cls", CODEX_SECURITY)
def test_codex_refuses_a_security_class_that_drops_the_flag_or_swaps_the_model(
    cls: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(codexrun.SPECS, cls, dataclasses.replace(codexrun.SPECS[cls], tier=""))
    with pytest.raises(codexrun.CodexRunError, match=cls):
        codexrun.build_argv("/bin/codex", cls, "/r", "/o")
    monkeypatch.setitem(codexrun.SPECS, cls, dataclasses.replace(codexrun.SPECS[cls], tier="daybreak_blue", model="x"))
    with pytest.raises(codexrun.CodexRunError, match=cls):
        codexrun.build_argv("/bin/codex", cls, "/r", "/o")


def test_codex_unknown_class_is_a_refusal_not_a_key_error() -> None:
    with pytest.raises(agentpolicy.PolicyError):  # the policy table refuses it first (#666)
        codexrun.build_argv("/bin/codex", "brand-new", "/r", "/o")


# -- environment override ---------------------------------------------------------------------------------------------


def test_env_override_refused_for_a_non_security_class() -> None:
    with pytest.raises(CyberTierError, match="copy"):
        refuse_env_override("copy", {"SAFO_CODEX_MODEL": " Gpt-DayBreak-Blue-Latest", "PATH": "/bin"})
    with pytest.raises(CyberTierError):
        refuse_env_override("copy", {"CODEX_ARGS": "--cyber-access-program x"})


def test_env_override_is_fine_for_security_and_for_unrelated_values() -> None:
    refuse_env_override("security", {"SAFO_CODEX_MODEL": "gpt-daybreak-blue-latest"})
    refuse_env_override("copy", {"SAFO_X": "1", "PATH": "/home/daybreak/bin"})  # PATH is not a routing variable


# -- the pace route ---------------------------------------------------------------------------------------------------


def test_pace_routes_only_security_classes_to_the_cyber_tier() -> None:
    assert pace.route("security-review", "normal") == "D"
    for row in pace._ROUTES.values():
        assert "D" not in row
    for cls in pace._ROUTES:
        for mode in pace.LADDER:
            assert pace.route(cls, mode) != "D"


# -- the real entry points, every class and shape (the wiring, not only the helper) ---------------------------------


def _shape_names() -> list[str]:
    return [s.name for s in parse_agents(agents_dict()).shapes]


@pytest.mark.parametrize("shape", _shape_names())
def test_entry_load_refuses_every_non_security_shape_naming_the_tier(shape: str) -> None:
    data = agents_dict()
    data["shapes"][shape]["fallback"] = [["gpt-daybreak-blue-latest"]]
    if may_use_cyber_tier(shape):  # a security shape is refused too, for a fallback that is not an agent on the tier
        data["shapes"][shape]["fallback"] = ["claude-sonnet"]
    with pytest.raises(CyberTierError, match=shape):
        parse_agents(data)


@pytest.mark.parametrize("shape", _shape_names())
def test_entry_resolver_refuses_every_non_security_shape_given_the_tier(shape: str) -> None:
    doc = parse_agents(agents_dict())
    model = "gpt-6.1-terra" if may_use_cyber_tier(shape) else "Daybreak-Blue"
    with pytest.raises(CyberTierError, match=shape):
        recommend(doc, shape, {}, model=model)


@pytest.mark.parametrize("shape", _shape_names())
def test_entry_resolver_refuses_every_non_security_shape_whose_agent_is_on_the_tier(shape: str) -> None:
    """The per-agent call inside the loop: the chain reaches a cyber-tier agent that the loader never saw."""
    doc = parse_agents(agents_dict())
    if may_use_cyber_tier(shape):
        pytest.skip("a security shape")
    first = doc.shape(shape).chain[0]
    agents = tuple(dataclasses.replace(a, model="gpt-daybreak-blue-latest") if a.id == first else a for a in doc.agents)
    with pytest.raises(CyberTierError, match=shape):
        recommend(dataclasses.replace(doc, agents=agents), shape, {})


@pytest.mark.parametrize("cls", sorted(codexrun.SPECS))
def test_entry_codex_builder_refuses_every_class_whose_spec_disagrees(
    cls: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    spec = codexrun.SPECS[cls]
    if may_use_cyber_tier(cls):
        bad = dataclasses.replace(spec, tier="")
    else:
        bad = dataclasses.replace(spec, tier=codexrun.DAYBREAK_TIER)
    monkeypatch.setitem(codexrun.SPECS, cls, bad)
    with pytest.raises(codexrun.CodexRunError, match=cls):
        codexrun.build_argv("/bin/codex", cls, "/r", "/o")


# -- the other direction: a security shape resolves ONLY to the cyber tier (round 1, FOUND-1) ---------------------

APPROVED = "gpt-6-sol"
EXTRA_SECURITY_SHAPES = ["security-report", "security-handoff", "security-remediation"]


def secure_data() -> dict[str, Any]:
    """The shipped agents plus the three report shapes, all on the cyber-tier agent."""
    data = agents_dict()
    for name in EXTRA_SECURITY_SHAPES:
        data["shapes"][name] = {"description": "Security work report.", "prefer": ["codex-cyber"]}
    return data


def _security_shapes() -> list[str]:
    return sorted(set(_shape_names()) & CYBER_CLASSES) + EXTRA_SECURITY_SHAPES


def test_shipped_security_shape_is_on_the_cyber_tier() -> None:
    doc = parse_agents(secure_data())
    for name in _security_shapes():
        assert doc.agent(doc.shape(name).prefer[0]).model == APPROVED
        assert recommend(doc, name, {}).agent == "codex-cyber"


def _mutations() -> dict[str, Any]:
    def general_prefer(d: dict[str, Any], s: str) -> None:
        d["shapes"][s]["prefer"] = ["codex"]

    def empty_model(d: dict[str, Any], s: str) -> None:
        d["agents"]["codex-cyber"]["model"] = ""

    def missing_model(d: dict[str, Any], s: str) -> None:
        del d["agents"]["codex-cyber"]["model"]

    def wrong_model(d: dict[str, Any], s: str) -> None:
        d["agents"]["codex-cyber"]["model"] = "gpt-6.1-terra"

    def general_fallback(d: dict[str, Any], s: str) -> None:
        d["shapes"][s]["fallback"] = ["claude-sonnet"]

    def general_reviewer(d: dict[str, Any], s: str) -> None:
        d["shapes"][s]["reviewer"] = ["claude-sonnet"]

    def general_pace_target(d: dict[str, Any], s: str) -> None:
        d["thresholds"].append({"agent": "codex-cyber", "meter": "five_hour", "above": 50, "then": "claude-sonnet"})

    def local_model(d: dict[str, Any], s: str) -> None:
        d["shapes"][s]["local"] = {"role": "general"}

    return {
        f.__name__: f
        for f in (
            general_prefer,
            empty_model,
            missing_model,
            wrong_model,
            general_fallback,
            general_reviewer,
            general_pace_target,
            local_model,
        )
    }


MUTATIONS = _mutations()
AGENT_LEVEL = {"empty_model", "missing_model", "wrong_model", "general_pace_target"}


@pytest.mark.parametrize("mutation", sorted(MUTATIONS))
@pytest.mark.parametrize("shape", _security_shapes())
def test_load_refuses_a_security_shape_that_can_reach_a_general_agent(shape: str, mutation: str) -> None:
    data = secure_data()
    MUTATIONS[mutation](data, shape)
    with pytest.raises(CyberTierError) as err:
        parse_agents(data)
    # an agent-level mutation breaks every security shape that uses the agent, so any one of them may be named first
    named = shape in str(err.value) or (
        mutation in AGENT_LEVEL and any(c in str(err.value) for c in _security_shapes())
    )
    assert named
    assert "claude-sonnet" not in str(err.value) and "gpt-6.1" not in str(err.value)


def test_load_refuses_a_security_shape_with_no_cyber_candidate_at_all() -> None:
    data = secure_data()
    data["shapes"]["adversarial-review"]["prefer"] = []
    with pytest.raises(ConfigError):
        parse_agents(data)


def _resolver_mutations(doc: AgentsFile, shape: str) -> dict[str, AgentsFile]:
    from safo.agentsfile import Threshold

    s = doc.shape(shape)

    def with_shape(**kw: Any) -> AgentsFile:
        return dataclasses.replace(
            doc, shapes=tuple(dataclasses.replace(x, **kw) if x.name == shape else x for x in doc.shapes)
        )

    def with_model(model: str) -> AgentsFile:
        return dataclasses.replace(
            doc, agents=tuple(dataclasses.replace(a, model=model) if a.id == s.prefer[0] else a for a in doc.agents)
        )

    return {
        "general_prefer": with_shape(prefer=("codex",)),
        "general_fallback": with_shape(fallback=("claude-sonnet",)),
        "general_reviewer": with_shape(reviewer=("claude-sonnet",)),
        "empty_model": with_model(""),
        "wrong_model": with_model("gpt-6.1-terra"),
        "general_pace_target": dataclasses.replace(
            doc, thresholds=(Threshold(s.prefer[0], "five_hour", 50.0, "claude-sonnet"),)
        ),
        "local_model": with_shape(local_model="small-4b-agent"),
    }


@pytest.mark.parametrize(
    "mutation",
    [
        "general_prefer",
        "general_fallback",
        "general_reviewer",
        "empty_model",
        "wrong_model",
        "general_pace_target",
        "local_model",
    ],
)
@pytest.mark.parametrize("shape", _security_shapes())
def test_resolver_refuses_a_security_shape_that_can_reach_a_general_agent(shape: str, mutation: str) -> None:
    doc = parse_agents(secure_data())
    bad = _resolver_mutations(doc, shape)[mutation]
    headroom = {"five_hour": 90.0} if mutation == "general_pace_target" else {}
    with pytest.raises(CyberTierError, match=shape):
        recommend(bad, shape, headroom)


@pytest.mark.parametrize("shape", _security_shapes())
def test_resolver_refuses_a_security_model_override_that_is_not_the_approved_model(shape: str) -> None:
    doc = parse_agents(secure_data())
    with pytest.raises(CyberTierError, match=shape):
        recommend(doc, shape, {}, model="gpt-6.1-terra")
    assert recommend(doc, shape, {}, model=APPROVED).agent == "codex-cyber"


@pytest.mark.parametrize("shape", _security_shapes())
def test_degraded_security_shape_stops_and_reports_never_a_general_agent(shape: str) -> None:
    from safo.agentsfile import Threshold

    doc = parse_agents(secure_data())
    tripped = dataclasses.replace(doc, thresholds=(Threshold("codex-cyber", "five_hour", 50.0, "codex-cyber"),))
    r = recommend(tripped, shape, {"five_hour": 99.0})
    assert r.agent is None and r.skipped


# -- reachability through pace-list threshold chains (PR 723 review thread) -----------------------------------------

import time  # noqa: E402

from safo.agentsfile import Threshold  # noqa: E402
from safo.cyber_tier import check_agents_document  # noqa: E402


def hop_data(chain: list[tuple[str, bool]], shape: str, cycle_back: bool = False) -> dict[str, Any]:
    """Agents h0..hn (True = on the cyber tier) joined by pace thresholds h0 -> h1 -> ...; `shape` points at h0 only."""
    data = secure_data()
    for i, (name, cyber) in enumerate(chain):
        data["agents"][name] = copy.deepcopy(data["agents"]["codex"])
        if cyber:
            data["agents"][name]["model"] = APPROVED
            data["agents"][name]["limits"]["cyber_argv"] = [
                "--cyber-access-program",
                "daybreak_blue",
                "-c",
                "daybreak=true",
            ]
        if i + 1 < len(chain):
            data["thresholds"].append({"agent": name, "meter": "five_hour", "above": 50, "then": chain[i + 1][0]})
    if cycle_back:
        data["thresholds"].append({"agent": chain[-1][0], "meter": "weekly", "above": 50, "then": chain[0][0]})
    data["shapes"][shape].update(prefer=[chain[0][0]], fallback=[], reviewer=[])
    data["shapes"][shape].pop("local", None)
    return data


G, C = False, True
NON_SECURITY_CHAINS = {
    "two-hop": [("h0", G), ("h1", G), ("h2", C)],
    "three-hop": [("h0", G), ("h1", G), ("h2", G), ("h3", C)],
    "cyclic": [("h0", G), ("h1", C), ("h2", G)],
}


@pytest.mark.parametrize("kind", sorted(NON_SECURITY_CHAINS))
def test_load_refuses_a_non_security_shape_that_reaches_the_tier_through_a_threshold_chain(kind: str) -> None:
    data = hop_data(NON_SECURITY_CHAINS[kind], "technical-docs", cycle_back=kind == "cyclic")
    with pytest.raises(CyberTierError, match="technical-docs"):
        parse_agents(data)


def test_load_allows_a_general_threshold_cycle_and_does_not_hang() -> None:
    chain = [("h0", G), ("h1", G), ("h2", G)]
    parse_agents(hop_data(chain, "technical-docs", cycle_back=True))


@pytest.mark.parametrize(
    ("chain", "cycle"),
    [
        ([("h0", C), ("h1", C), ("h2", G)], False),
        ([("h0", C), ("h1", C), ("h2", C), ("h3", G)], False),
        ([("h0", C), ("h1", C), ("h2", G)], True),
    ],
)
@pytest.mark.parametrize("shape", _security_shapes())
def test_load_refuses_a_security_shape_whose_chain_ends_on_a_general_agent(
    shape: str, chain: list[tuple[str, bool]], cycle: bool
) -> None:
    with pytest.raises(CyberTierError):
        parse_agents(hop_data(chain, shape, cycle_back=cycle))


@pytest.mark.parametrize("cycle", [False, True])
@pytest.mark.parametrize("shape", _security_shapes())
def test_load_allows_a_security_shape_when_every_hop_is_on_the_tier(shape: str, cycle: bool) -> None:
    chain = [("h0", C), ("h1", C), ("h2", C)]
    doc = parse_agents(hop_data(chain, shape, cycle_back=cycle))
    assert recommend(doc, shape, {}).agent == "h0"
    assert recommend(doc, shape, {"five_hour": 99.0, "weekly": 99.0}).agent in ("h1", "h2", None)


def _resolver_doc(shape: str, thresholds: tuple[Threshold, ...]) -> AgentsFile:
    """A loader-approved document with the threshold list replaced afterwards, so only the resolver can refuse."""
    base = parse_agents(secure_data())
    extra = (
        *tuple(
            dataclasses.replace(base.agent("codex"), id=f"h{i}", model=APPROVED if i >= 100 else "") for i in range(4)
        ),
        dataclasses.replace(base.agent("codex-cyber"), id="c0"),
        dataclasses.replace(base.agent("codex-cyber"), id="c1"),
    )
    return dataclasses.replace(base, agents=(*base.agents, *extra), thresholds=thresholds)


def _t(a: str, b: str, meter: str = "five_hour") -> Threshold:
    return Threshold(a, meter, 50.0, b)


@pytest.mark.parametrize(
    "edges",
    [
        [("h0", "h1"), ("h1", "codex-cyber")],  # two hops
        [("h0", "h1"), ("h1", "h2"), ("h2", "codex-cyber")],  # three hops
        [("h0", "h1"), ("h1", "h0"), ("h1", "codex-cyber")],  # cycle with an exit to the tier
    ],
)
def test_resolver_refuses_a_non_security_shape_that_reaches_the_tier_through_a_chain(
    edges: list[tuple[str, str]],
) -> None:
    doc = _resolver_doc("technical-docs", tuple(_t(a, b) for a, b in edges))
    shape = dataclasses.replace(doc.shape("technical-docs"), prefer=("h0",), fallback=(), reviewer=())
    doc = dataclasses.replace(doc, shapes=tuple(shape if s.name == "technical-docs" else s for s in doc.shapes))
    with pytest.raises(CyberTierError, match="technical-docs"):
        recommend(doc, "technical-docs", {})


@pytest.mark.parametrize(
    "edges",
    [
        [("c0", "c1"), ("c1", "h0")],  # two hops ending general
        [("c0", "c1"), ("c1", "codex-cyber"), ("codex-cyber", "h1")],  # three hops
        [("c0", "c1"), ("c1", "c0"), ("c1", "h2")],  # cycle with a general exit
    ],
)
@pytest.mark.parametrize("shape", _security_shapes())
def test_resolver_refuses_a_security_shape_whose_chain_ends_on_a_general_agent(
    shape: str, edges: list[tuple[str, str]]
) -> None:
    doc = _resolver_doc(shape, tuple(_t(a, b) for a, b in edges))
    s = dataclasses.replace(doc.shape(shape), prefer=("c0",), fallback=(), reviewer=())
    doc = dataclasses.replace(doc, shapes=tuple(s if x.name == shape else x for x in doc.shapes))
    with pytest.raises(CyberTierError, match=shape):
        recommend(doc, shape, {})


@pytest.mark.parametrize("shape", _security_shapes())
def test_resolver_allows_an_all_cyber_cycle(shape: str) -> None:
    doc = _resolver_doc(shape, (_t("c0", "c1"), _t("c1", "c0"), _t("c1", "codex-cyber")))
    s = dataclasses.replace(doc.shape(shape), prefer=("c0",), fallback=(), reviewer=())
    doc = dataclasses.replace(doc, shapes=tuple(s if x.name == shape else x for x in doc.shapes))
    assert recommend(doc, shape, {}).agent == "c0"


def test_a_long_chain_and_a_cycle_finish_quickly_at_load_and_resolve() -> None:
    n = 400
    agents = {f"a{i}": {"name": "x", "kind": "codex", "role": "r"} for i in range(n)}
    thresholds = [{"agent": f"a{i}", "meter": "five_hour", "above": 50, "then": f"a{(i + 1) % n}"} for i in range(n)]
    top: dict[str, Any] = {
        "agents": agents,
        "shapes": {"technical-docs": {"prefer": ["a0"]}},
        "thresholds": thresholds,
    }
    start = time.monotonic()
    check_agents_document(top)  # a 400-agent cycle with no cyber agent: allowed, and not a hang
    top["agents"]["a399"]["model"] = APPROVED
    top["agents"]["a399"]["limits"] = {"cyber_argv": ["--cyber-access-program", "daybreak_blue", "-c", "daybreak=true"]}
    with pytest.raises(CyberTierError):
        check_agents_document(top)
    base = parse_agents(secure_data())
    many = tuple(dataclasses.replace(base.agent("codex"), id=f"a{i}") for i in range(n))
    ts = tuple(Threshold(f"a{i}", "five_hour", 50.0, f"a{(i + 1) % n}") for i in range(n))
    doc = dataclasses.replace(base, agents=(*base.agents, *many), thresholds=ts)
    s = dataclasses.replace(doc.shape("technical-docs"), prefer=("a0",), fallback=(), reviewer=())
    doc = dataclasses.replace(doc, shapes=tuple(s if x.name == "technical-docs" else x for x in doc.shapes))
    assert recommend(doc, "technical-docs", {}).agent == "a0"
    assert time.monotonic() - start < 5


def test_a_graph_over_the_node_bound_is_refused_not_walked_forever() -> None:
    n = 3000
    agents = {f"a{i}": {"name": "x", "kind": "codex", "role": "r"} for i in range(n)}
    thresholds = [{"agent": f"a{i}", "meter": "five_hour", "above": 50, "then": f"a{i + 1}"} for i in range(n - 1)]
    top = {"agents": agents, "shapes": {"technical-docs": {"prefer": ["a0"]}}, "thresholds": thresholds}
    with pytest.raises(CyberTierError, match="technical-docs"):
        check_agents_document(top)


# -- model values, aliases and the local-override merge -----------------------------


@pytest.mark.parametrize("model", [7, [APPROVED], {"m": APPROVED}, None])
def test_a_model_that_is_not_a_string_is_not_on_the_tier(model: Any) -> None:
    data = secure_data()
    data["agents"]["codex-cyber"]["model"] = model
    with pytest.raises(ConfigError):
        parse_agents(data)


def test_a_number_model_on_a_general_agent_is_not_a_cyber_reference() -> None:
    top = {"agents": {"g": {"model": 7}}, "shapes": {"technical-docs": {"prefer": ["g"]}}}
    check_agents_document(top)  # neither on the tier nor naming it: no refusal here (the schema rejects the number)


def test_yaml_aliases_and_merge_keys_on_the_model_are_refused_before_the_check(tmp_path: Any) -> None:
    from safo.agentsfile import load_agents

    for text in (
        "version: 1\nagents:\n  a: &m\n    model: gpt-daybreak-blue-latest\n  b:\n    model: *m\nshapes: {}\n",
        "version: 1\nagents:\n  a:\n    <<: {model: gpt-daybreak-blue-latest}\nshapes: {}\n",
    ):
        p = tmp_path / "agents.yaml"
        p.write_text(text)
        p.chmod(0o600)
        with pytest.raises(ConfigError, match=r"aliases|merge keys"):
            load_agents(p)


def test_the_local_override_merge_is_checked_after_the_merge(tmp_path: Any) -> None:
    import yaml

    from safo.agentsfile import load_agents_merged

    base = tmp_path / "agents.yaml"
    base.write_text(yaml.safe_dump(secure_data()))
    base.chmod(0o600)
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "lessons.md").write_bytes((Path(__file__).parent.parent / "docs" / "lessons.md").read_bytes())
    local = tmp_path / "agents.local.yaml"
    local.write_text(yaml.safe_dump({"shapes": {"technical-docs": {"fallback": ["codex-cyber"]}}}))
    local.chmod(0o600)
    with pytest.raises(CyberTierError, match="technical-docs"):
        load_agents_merged(base, local)
    local.write_text(yaml.safe_dump({"shapes": {"adversarial-review": {"fallback": ["claude-sonnet"]}}}))
    with pytest.raises(CyberTierError, match="adversarial-review"):
        load_agents_merged(base, local)


# -- the effective model after endpoint selection (round 2, FOUND-2) ------------------------------------------------


def _ollama_security_data(models: list[str]) -> dict[str, Any]:
    """An ollama agent that declares the approved model, serving `models` on its general endpoint."""
    data = secure_data()
    agent = copy.deepcopy(data["agents"]["ollama"])
    agent["model"] = APPROVED
    agent["limits"]["cyber_argv"] = ["--cyber-access-program", "daybreak_blue", "-c", "daybreak=true"]
    agent["endpoints"] = [e for e in agent["endpoints"] if "general" in e["roles"]]
    agent["endpoints"][0].update(models=list(models), protected_models=[], loaded_num_ctx={})
    data["agents"]["ollama-cyber"] = agent
    data["shapes"]["adversarial-review"] = {"description": "Security review.", "prefer": ["ollama-cyber"]}
    return data


def _ollama_probes() -> dict[str, Any]:
    from safo.ollama import Probe

    return {"instance-a": Probe("instance-a", "http://127.0.0.1:9", True, (), ())}


def test_load_refuses_a_cyber_agent_whose_endpoint_serves_another_model() -> None:
    with pytest.raises(ConfigError):
        parse_agents(_ollama_security_data(["small-4b-agent"]))


def test_ollama_declaration_is_refused_by_loader_and_routing() -> None:
    from safo.cyber_tier import _raw_agent_on_tier, check_agent_for_shape

    data = _ollama_security_data([APPROVED])
    raw = data["agents"]["ollama-cyber"]
    assert not _raw_agent_on_tier(raw)
    assert not _raw_agent_on_tier({**raw, "endpoints": []})
    data["shapes"]["adversarial-review"]["prefer"] = ["codex-cyber"]
    with pytest.raises(ConfigError, match="only a Codex wrapper"):
        parse_agents(data)
    doc = parse_agents(secure_data())
    agent = dataclasses.replace(doc.agent("ollama"), model=APPROVED, limits=tuple(raw["limits"].items()))
    with pytest.raises(CyberTierError):
        check_agent_for_shape("adversarial-review", agent)
    with pytest.raises(CyberTierError):
        check_agent_for_shape("adversarial-review", dataclasses.replace(agent, endpoints=()))
    from safo.routing import resolve_endpoint

    endpoint_spec = dataclasses.replace(agent.endpoints[0], models=(APPROVED,), protected_models=())
    agent = dataclasses.replace(agent, endpoints=(endpoint_spec,))
    probes = {endpoint_spec.id: next(iter(_ollama_probes().values()))}
    endpoint, _, _ = resolve_endpoint(agent, doc.shape("adversarial-review"), probes, model=APPROVED)
    assert endpoint is None


def test_codex_declaration_requires_exact_canonical_pairs() -> None:
    from safo.cyber_tier import _raw_agent_on_tier, check_agent_for_shape

    raw = copy.deepcopy(secure_data()["agents"]["codex-cyber"])
    assert _raw_agent_on_tier(raw)
    doc = parse_agents(secure_data())
    agent = doc.agent("codex-cyber")
    check_agent_for_shape("adversarial-review", agent)
    raw["limits"]["cyber_argv"].extend(["-c", "other=true"])
    assert not _raw_agent_on_tier(raw)
    bad = dataclasses.replace(agent, limits=tuple(raw["limits"].items()))
    with pytest.raises(CyberTierError):
        check_agent_for_shape("adversarial-review", bad)


# -- the positive check is exact, not folded (round 3, FOUND-3) -------------------------------------------------------

LOOKALIKES = [
    "gptdaybreakbluelatest",  # punctuation deleted
    "gpt---daybreak_blue latest",  # separators inserted and swapped
    "gpt-daybreak-blue-latest ",  # trailing whitespace
    " gpt-daybreak-blue-latest",
    "GPT-DAYBREAK-BLUE-LATEST",  # case
    "gpt-daybreak-blue-lat" + chr(0x435) + "st",  # Cyrillic e
    "gpt" + chr(0x2010) + "daybreak-blue-latest",  # Unicode hyphen
    "gpt-daybreak-blue-latest" + chr(0x200B),  # zero-width space
]


@pytest.mark.parametrize("name", LOOKALIKES)
def test_positive_check_is_exact(name: str) -> None:
    from safo.cyber_tier import is_cyber_model

    flags = ["--cyber-access-program", "daybreak_blue", "-c", "daybreak=true"]
    assert is_cyber_model(APPROVED, flags) and not is_cyber_model(name, flags)


@pytest.mark.parametrize("name", LOOKALIKES)
def test_load_refuses_a_lookalike_model_for_a_security_agent(name: str) -> None:
    with pytest.raises(ConfigError):
        parse_agents(_ollama_security_data([name]))
    data = secure_data()
    data["agents"]["codex-cyber"]["model"] = name
    with pytest.raises(ConfigError):
        parse_agents(data)


# -- the Codex table check is exact for security rows (round 4, FOUND-4) ----------------------------------------------


@pytest.mark.parametrize("name", LOOKALIKES)
def test_codex_table_check_refuses_a_lookalike_model_on_a_security_row(name: str) -> None:
    specs = dict(codexrun.SPECS)
    specs["security"] = dataclasses.replace(specs["security"], model=name)
    with pytest.raises(RuntimeError):
        codexrun._check_table(specs)


def test_codex_table_check_refuses_a_non_security_row_that_names_the_tier() -> None:
    specs = dict(codexrun.SPECS)
    specs["review"] = dataclasses.replace(specs["review"], model="DAYBREAK_BLUE")
    with pytest.raises(RuntimeError):
        codexrun._check_table(specs)
    codexrun._check_table(dict(codexrun.SPECS))


def test_model_requires_both_daybreak_flags() -> None:
    from safo.cyber_tier import is_cyber_model

    flags = ["--cyber-access-program", "daybreak_blue", "-c", "daybreak=true"]
    assert is_cyber_model("gpt-6-sol", flags)
    assert not is_cyber_model("gpt-6-sol")
    assert not is_cyber_model("gpt-6-sol", flags[:2])
    assert not is_cyber_model("gpt-6-sol", flags[2:])
    codexrun.check_tier("copy", ["-m", "gpt-6-sol"])
    with pytest.raises(codexrun.CodexRunError):
        codexrun.check_tier("copy", ["-m", "gpt-6-sol", *flags])


@pytest.mark.parametrize("missing", ["program", "config", "blue", "red"])
def test_security_argv_refuses_missing_flags_and_dead_aliases(missing: str) -> None:
    argv = ["-m", "gpt-6-sol", "--cyber-access-program", "daybreak_blue", "-c", "daybreak=true"]
    if missing == "program":
        del argv[2:4]
    elif missing == "config":
        del argv[4:6]
    else:
        argv[1] = f"gpt-daybreak-{missing}-latest"
    with pytest.raises(codexrun.CodexRunError, match="gpt-6-sol"):
        codexrun.check_tier("security", argv)


@pytest.mark.parametrize(
    "flags",
    [
        ["--", "--cyber-access-program", "daybreak_blue", "-c", "daybreak=true"],
        ["--cyber-access-program", "daybreak_blue", "-c", "daybreak=true", "-c", "daybreak=false"],
        ["--cyber-access-program", "daybreak_blue", "-c", "daybreak=true", "-c", "daybreak=true"],
        ["--cyber-access-program", "daybreak_blue", "-c", "daybreak=true", "-c", "daybreak="],
        ["--cyber-access-program", "daybreak_blue", "-c", "daybreak=true", "-c", 'daybreak="true"'],
        ["--cyber-access-program", "daybreak_blue", "-c", "daybreak=true", "--cyber-access-program=daybreak_blue"],
    ],
)
def test_cyber_flags_reject_ambiguous_arguments(flags: list[str]) -> None:
    from safo.cyber_tier import is_cyber_model

    assert not is_cyber_model("gpt-6-sol", flags)


def test_cyber_flags_allow_either_order_and_unrelated_settings() -> None:
    from safo.cyber_tier import is_cyber_model

    assert is_cyber_model(
        "gpt-6-sol", ["-c", "other=value", "-c", "daybreak=true", "--cyber-access-program", "daybreak_blue"]
    )


@pytest.mark.parametrize("value", ["--cyber-access-program daybreak_blue -c daybreak=true", [["-c"]], ["-c", 1]])
def test_declared_flags_require_a_flat_string_list(value: object) -> None:
    from safo.cyber_tier import _declared_flags

    assert _declared_flags({"cyber_argv": value}) == []


@pytest.mark.parametrize(
    "argv",
    [
        ["--cyber-access-program", "daybreak_blue", "-c", "daybreak=true", "--", "-m", "gpt-6-sol"],
        ["--", "-m", "gpt-6-sol"],
        ["-m", "gpt-6-sol", "--", "--cyber-access-program", "daybreak_blue", "-c", "daybreak=true"],
    ],
)
def test_security_argv_ignores_prompt_options(argv: list[str]) -> None:
    with pytest.raises(codexrun.CodexRunError):
        codexrun.check_tier("security", argv)
    codexrun.check_tier(
        "security", ["-m", APPROVED, "--cyber-access-program", "daybreak_blue", "-c", "daybreak=true", "--", "prompt"]
    )


@pytest.mark.parametrize("cls", ["copy", "security"])
@pytest.mark.parametrize(
    "extra",
    [
        ["--cyber-access-program=daybreak_blue"],
        ["-c=daybreak=true"],
        ["-cdaybreak=true"],
        ["--config=daybreak=true"],
        ["--config", "daybreak=true"],
    ],
)
def test_tier_rejects_noncanonical_cyber_options(cls: str, extra: list[str]) -> None:
    argv = ["-m", "gpt-6-sol"]
    if cls == "security":
        argv += ["--cyber-access-program", "daybreak_blue", "-c", "daybreak=true"]
    with pytest.raises(codexrun.CodexRunError):
        codexrun.check_tier(cls, argv + extra)


@pytest.mark.parametrize("cls", ["copy", "security"])
@pytest.mark.parametrize("flag", ["-c", "-m", "--cyber-access-program"])
@pytest.mark.parametrize("suffix", [[], ["--", "prompt"]])
def test_tier_rejects_dangling_options(cls: str, flag: str, suffix: list[str]) -> None:
    argv = ["-m", "gpt-6-sol"]
    if cls == "security":
        argv += ["--cyber-access-program", "daybreak_blue", "-c", "daybreak=true"]
    with pytest.raises(codexrun.CodexRunError):
        codexrun.check_tier(cls, [*argv, flag, *suffix])


@pytest.mark.parametrize("cls", ["copy", "security"])
@pytest.mark.parametrize("setting", ["DayBreak=true", "'DAYBREAK'=true", ' "DayBreak" =true'])
@pytest.mark.parametrize("option", ["-c", "--config", "--config=", "-c="])
def test_tier_rejects_case_variant_daybreak_keys(cls: str, setting: str, option: str) -> None:
    argv = ["-m", APPROVED]
    if cls == "security":
        argv += ["--cyber-access-program", "daybreak_blue", "-c", "daybreak=true"]
    extra = [option, setting] if option in {"-c", "--config"} else [option + setting]
    with pytest.raises(codexrun.CodexRunError):
        codexrun.check_tier(cls, argv + extra)


@pytest.mark.parametrize("cls", ["copy", "security"])
@pytest.mark.parametrize("flag", ["-m", "-c", "--cyber-access-program"])
@pytest.mark.parametrize("suffix", [["--config", "x=y"], [""], []])
def test_tier_rejects_missing_option_values_anywhere(cls: str, flag: str, suffix: list[str]) -> None:
    argv = ["-m", APPROVED]
    if cls == "security":
        argv += ["--cyber-access-program", "daybreak_blue", "-c", "daybreak=true"]
    with pytest.raises(codexrun.CodexRunError, match="needs a value"):
        codexrun.check_tier(cls, [*argv, flag, *suffix])
