# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""What is returned to a requester (P3, P4), what an adapter may propose (P5,
P6), what leaves and enters in bundles (P9) and what a request may cost (P11),
checked at every entry point that can produce the effect."""
from __future__ import annotations

import math
from dataclasses import replace

import pytest
from hypothesis import given
from hypothesis import strategies as st

from governed_objects.agent.session import GovernedAgentSession
from governed_objects.domain.command import (
    AddRelationship, Command, CreateObject, ReadObject, TransitionState,
)
from governed_objects.domain.models import Decision, Relationship
from governed_objects.interchange.export import ExportRefused
from governed_objects.interchange.governance import TypeScopedGovernance
from governed_objects.interchange.importer import (
    BUNDLE_CLOSURE_VIOLATED, MALFORMED_ARTIFACT, ImportRefused, ImportRelationship,
)
from governed_objects.limits import Limits
from governed_objects.llm.model import ToolCall
from governed_objects.llm.tools.surface import GovernedAgentTools
from governed_objects.policy.outcomes import OutcomeCategory
from governed_objects.types.registry import TypeRegistry
from governed_objects.types.schema import ObjectTypeDefinition
from tests.property.world import ALL_CAPS, ITEM, REFERENCE, World

SURROGATE = "bad\ud800text"
# The lifecycle state is protected: only a holder of f.a may read it.
STATE_RULE = {"state": {"read": ["f.a"]}}


def _reader(world, identity="reader", without=("f.a",)):
    return world.actor(identity, ALL_CAPS - set(without))


def _session(world, actor):
    world.app("app", ALL_CAPS)
    world.mandate("m", world.owner, actor, [c for c in actor.capabilities], purposes=["p"])
    return GovernedAgentSession(world.runtime, actor=actor, application_id="app",
                                mandate_id="m", purpose="p")


# --- P3/P4: a withheld lifecycle state --------------------------------------

@pytest.mark.parametrize("object_type", ["Doc", None])
@pytest.mark.parametrize("state", ["open", "done"])
def test_p3_p4_a_state_filter_never_matches_a_withheld_state(object_type, state):
    world = World(field_access=STATE_RULE)
    world.create("open-doc")
    world.create("done-doc")
    assert world.runtime.execute(TransitionState("done-doc", "finish"), actor=world.owner).decision == Decision.ALLOW
    reader = _reader(world)
    session = _session(world, reader)
    kwargs = {"object_type": object_type, "state": state}
    assert world.runtime.query(reader, **kwargs) == []
    assert world.runtime.query(reader, object_types=["Doc"], state=state) == []
    assert session.query(**kwargs) == []
    arguments = {k: v for k, v in kwargs.items() if v is not None}
    tool = GovernedAgentTools(session).execute(ToolCall(id="1", name="query_objects", arguments=arguments))
    assert not tool.objects
    # A requester who may read the state is filtered by it, with or without a type.
    assert [o.id for o in world.runtime.query(world.owner, **kwargs) if o.type == "Doc"] == [f"{state}-doc"]


def _no_state(events):
    for event in events:
        assert event.previous_state is None and event.new_state is None
        assert "state" not in (event.details.get("accepted_post_image") or {})


def test_p3_a_read_result_never_carries_a_withheld_state():
    world = World(field_access=STATE_RULE)
    world.create("d", {"public": "x"})
    reader = _reader(world)
    result = world.runtime.execute(ReadObject("d"), actor=reader)
    assert result.decision == Decision.ALLOW and result.events
    _no_state(result.events)
    assert result.previous_state is None and result.new_state is None
    _no_state(_session(world, reader).read("d").events)
    full = world.runtime.execute(ReadObject("d"), actor=world.owner)
    assert full.events[0].new_state == "open"


@pytest.mark.parametrize("fields", [None, ["secret"]])
def test_p4_a_read_with_every_field_withheld_is_the_unreadable_answer(fields):
    world = World(field_access={name: {"read": ["f.a"]} for name in ("public", "secret")})
    world.create("d", {"public": "x", "secret": "y"})
    nobody = world.actor("nobody", [])
    command = ReadObject("d", fields=fields) if fields else ReadObject("d")
    withheld = world.runtime.execute(command, actor=_reader(world))
    refused = world.runtime.execute(command, actor=nobody)
    assert withheld.model_dump() == refused.model_dump()
    assert withheld.outcome_category == OutcomeCategory.AUTHORIZATION_DENIED
    assert withheld.deny_reason == "READ_NOT_AUTHORIZED"


# --- P3: governed history is Canonical History ------------------------------

def test_p3_governed_history_holds_accepted_changes_only():
    world = World()
    world.create("d", {"public": "x"})
    outsider = world.actor("outsider", ["doc.read"])
    assert world.runtime.execute(TransitionState("d", "finish"), actor=outsider).decision == Decision.DENY
    assert world.runtime.execute(Command("update", "d", payload={"set": {"public": "y"}}), actor=world.owner).decision == Decision.ALLOW
    assert world.runtime.execute(ReadObject("d"), actor=world.owner).decision == Decision.ALLOW
    reader = _reader(world)
    session = _session(world, reader)
    accepted = [e.event_id for e in world.runtime.accepted_history("d")]
    assert [e.event_id for e in world.runtime.read_history(reader, "d")] == accepted
    assert [e.event_id for e in session.history("d")] == accepted
    tool = GovernedAgentTools(session).execute(ToolCall(id="1", name="get_history", arguments={"object_id": "d"}))
    assert [row["decision"] for row in tool.objects] == ["ALLOW"] * len(accepted)
    assert any(e.decision == Decision.DENY for e in world.runtime.history("d"))


# --- P5/P6: what an adapter proposes ----------------------------------------

def _lie(world, identity, **update):
    world.adapter.lie = lambda obj: obj.model_copy(update=update)
    before = world.canonical()
    result = world.runtime.execute(Command("lie", identity), actor=world.owner)
    return result, before


def _refused(world, result, before):
    assert result.decision == Decision.DENY, result.reason
    assert result.deny_reason == "ADAPTER_RESULT_INVALID"
    assert world.canonical() == before


@pytest.mark.parametrize("update", [
    {"state": "done"}, {"state": "bogus"}, {"state": ""},
    {"data": {"public": 1}}, {"data": {"public": float("nan")}},
    {"data": {"extra": float("inf")}}, {"data": {"extra": {1: "x"}}},
    {"data": {"extra": object()}}, {"data": None},
    {"metadata": {"m": float("nan")}}, {"metadata": {"m": b"x"}},
])
def test_p5_p6_an_invalid_adapter_result_changes_nothing(update):
    world = World()
    world.create("d", {"public": "x"})
    _refused(world, *_lie(world, "d", **update))


@given(state=st.text(max_size=6).filter(lambda s: s != "open"))
def test_p5_only_the_declared_target_state_is_accepted(state):
    world = World()
    world.create("d")
    result, before = _lie(world, "d", state=state)
    assert result.decision == Decision.DENY and world.canonical() == before


def test_p5_a_required_field_may_not_be_dropped():
    world = World()
    world.types.register(ObjectTypeDefinition(
        kind="Doc", type_version="1", initial_state="open",
        fields={"public": {"type": "string", "required": True}},
        states={"open": {"transitions": {"lie": "open"}}},
        actions={"create": {"requires": ["doc.create"]}, "lie": {"requires": ["doc.write"]}},
        read_requires=["doc.read"]))
    world.create("d", {"public": "x"})
    _refused(world, *_lie(world, "d", data={}))


@pytest.mark.parametrize("data", [{"title": 1}, {}, {"title": "t", "unknown": "u"}])
def test_p5_a_portable_object_keeps_the_portable_data_rules(data):
    world = World()
    world.create("i", {"title": "t"}, kind="Item")
    adapter = world.runtime._adapters.for_type("Item")
    adapter.adapter_execute = lambda obj, command, context: __import__(
        "governed_objects.adapters.context", fromlist=["x"]
    ).AdapterExecuteResult(success=True, object=obj.model_copy(update={"data": data}))
    before = world.canonical()
    _refused(world, world.runtime.execute(Command("edit", "i"), actor=world.owner), before)


@pytest.mark.parametrize("value", [123, "text", [["title", "x"]], [], 0, True, False])
def test_p6_a_non_mapping_set_is_a_governed_refusal(value):
    world = World()
    world.create("i", {"title": "t"}, kind="Item")
    before = world.canonical()
    result = world.runtime.execute(Command("edit", "i", payload={"set": value}), actor=world.owner)
    assert result.decision == Decision.DENY
    assert result.outcome_category == OutcomeCategory.SEMANTICALLY_INVALID
    assert world.canonical() == before
    assert world.runtime.uncommitted_changes() == []


# --- P9: closed bundles and direct import values ----------------------------

def test_p9_a_closed_export_holds_every_current_target():
    world = World(governed=True)
    world.create("b", {"title": "t"}, kind="Item")
    world.create("a", {"title": "t"}, kind="Item",
                 relationships=[{"relation": "near", "target_id": "b"}])
    export = world.runtime.export_interchange_bundle
    with pytest.raises(ExportRefused) as refused:
        export(["a"], actor=world.owner, closed=True)
    assert refused.value.code == BUNDLE_CLOSURE_VIOLATED
    assert export(["a", "b"], actor=world.owner, closed=True)["manifest"]["closed"] is True
    assert export(["a"], actor=world.owner, closed=False)["manifest"]["closed"] is False


def _bundle():
    from governed_objects.interchange.artifact import decode_artifact
    import json
    source = World(governed=True)
    source.create("b", {"title": "t"}, kind="Item")
    source.create("a", {"title": "t"}, kind="Item")
    assert source.runtime.execute(AddRelationship("a", "near", "b"), actor=source.owner).decision == Decision.ALLOW
    assert source.runtime.execute(Command("send", "a"), actor=source.owner).decision == Decision.ALLOW
    return decode_artifact(json.dumps(
        source.runtime.export_interchange_bundle(["a", "b"], actor=source.owner, closed=True)))


def _with_entry(bundle, effect, **changes):
    target = bundle.objects[0]
    history = tuple(replace(e, **changes) if e.effect == effect else e for e in target.history)
    assert history != target.history
    return replace(bundle, objects=(replace(target, history=history), *bundle.objects[1:]))


_EXTRA = ImportRelationship("a", "near", "b")


@pytest.mark.parametrize("effect, changes", [
    ("create", {"relationship": _EXTRA}),
    ("lifecycle_transition", {"relationship": _EXTRA}),
    ("lifecycle_transition", {"baseline_relationships": ()}),
    ("relationship_add", {"post_image": {"title": "t", "status": "draft"}}),
    ("relationship_add", {"baseline_relationships": ()}),
])
def test_p9_a_contradictory_entry_is_malformed(effect, changes):
    target = World(governed=True)
    with pytest.raises(ImportRefused) as refused:
        target.runtime.import_interchange_bundle(
            _with_entry(_bundle(), effect, **changes), actor=target.owner)
    assert refused.value.code == MALFORMED_ARTIFACT
    assert target.canonical() == {}


def test_p5_p9_an_importer_identity_must_be_text():
    target = World(governed=True)
    importer = target.actor(SURROGATE, ALL_CAPS)
    with pytest.raises(ImportRefused) as refused:
        target.runtime.import_interchange_bundle(_bundle(), actor=importer)
    assert refused.value.code == MALFORMED_ARTIFACT
    assert target.canonical() == {}


# --- P5: other text gaps ----------------------------------------------------

@pytest.mark.parametrize("name, references", [
    (SURROGATE, {("Doc", "1"): "r"}), ("n", {("Doc", "1"): SURROGATE}),
    ("n", {(SURROGATE, "1"): "r"}),
])
def test_p5_governance_holding_invalid_text_is_not_constructed(name, references):
    with pytest.raises(ValueError):
        TypeScopedGovernance(name, references)


def test_p5_p6_a_create_with_an_unstorable_reference_is_refused():
    world = World(governed=True)
    world.governance.reference_for = lambda *a: SURROGATE
    result = world.runtime.execute(CreateObject("d", "Doc", {}), actor=world.owner)
    assert result.decision == Decision.DENY and result.deny_reason == "SCHEMA_INVALID"
    assert world.canonical() == {}


@pytest.mark.parametrize("view", [{"public": SURROGATE}, {SURROGATE: "x"}])
def test_p5_a_provider_view_holding_invalid_text_is_not_stored(view):
    world = World()
    world.create("d", {"public": "x"})
    world.adapter.provider_view["d"] = view
    shown = world.runtime.materialize("d")
    assert "_provider_observed" not in shown.metadata
    assert "_provider_observed" not in world.store.get("d").metadata


# --- P1/P11: limits, observations, type graphs ------------------------------

@pytest.mark.parametrize("name", ["max_objects", "lease_seconds", "contention_wait_seconds"])
@pytest.mark.parametrize("value", [math.inf, -math.inf, math.nan])
def test_p11_a_limit_must_be_finite(name, value):
    with pytest.raises(ValueError):
        Limits(**{name: value})


def test_p1_an_observation_commit_rechecks_the_governance_reference():
    from governed_objects.observations.models import ExternalObservation, FieldChange
    world = World(governed=True)
    world.create("d", {"public": "x"})
    world.mark_restored("d")
    service = world.runtime._observations
    original = service._resolves
    answers = iter([True])
    service._resolves = lambda obj: next(answers, False)
    before = world.canonical()
    result = service.ingest(ExternalObservation(
        id="o1", object_id="d", provider_name="p", external_id="x",
        changes={"public": FieldChange(observed="y")}))
    service._resolves = original
    assert result.reason == "GOVERNANCE_UNRESOLVED", result
    assert world.canonical() == before


def test_p11_a_cyclic_type_graph_answers():
    types = TypeRegistry()
    for kind, parent in (("A", "B"), ("B", "A")):
        types.register(ObjectTypeDefinition(kind=kind, extends=parent))
    assert types.is_subtype("A", "B") and not types.is_subtype("A", "C")


@given(readable=st.integers(1, 3), hidden=st.integers(0, 30), cap=st.integers(1, 12),
       depth=st.integers(0, 3), results=st.integers(1, 5))
def test_p11_traversal_examines_no_more_than_its_object_limit(readable, hidden, cap, depth, results):
    world = World()
    names = [f"r{i}" for i in range(readable)]
    for name in names:
        world.create(name)
    for source in names:
        for target in names:
            if source < target:
                world.store.add(Relationship(source_id=source, relation="near", target_id=target))
        for i in range(hidden):
            world.store.add(Relationship(source_id=source, relation="near", target_id=f"gone{i}"))
    service = world.runtime._traversal
    service._limits = Limits(max_traversal_objects=cap, max_traversal_depth=max(depth, 1),
                             max_traversal_results=results)
    calls = []
    for method in ("_readable", "_materialize"):
        def wrap(object_id, *a, _real=getattr(service, method), **k):
            calls.append(object_id)
            return _real(object_id, *a, **k)
        setattr(service, method, wrap)
    world.runtime.traverse(world.owner, names[0], max_depth=5)
    # One look per object, the start included, whichever check makes it.
    assert len(calls) == len(set(calls)) <= cap
