# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Presence of a protected optional field (P3, P4), adapter and provider output
(P5, P6), query by state (P3, P5) and traversal past its object limit (P11)."""
from __future__ import annotations

import pytest

from governed_objects.adapters.context import AdapterExecuteResult
from governed_objects.domain.command import AddRelationship, Command, ReadObject, TransitionState
from governed_objects.domain.models import Decision, Relationship
from governed_objects.policy.reasons import DenyReason
from governed_objects.limits import Limits
from governed_objects.llm.model import ToolCall
from governed_objects.llm.tools.surface import GovernedAgentTools
from governed_objects.agent.session import GovernedAgentSession
from governed_objects.types.schema import FieldAccessRule, ObjectTypeDefinition
from tests.property.world import ALL_CAPS, World

HIDDEN = FieldAccessRule(read=["f.a"])


# --- Presence of a protected optional field ---------------------------

def _only_secret_type():
    return ObjectTypeDefinition(
        kind="Note", fields={"secret": {"type": "string"}},
        actions={"create": {"requires": ["doc.create"]}},
        read_requires=["doc.read"], field_access={"secret": HIDDEN})


def _answer(result):
    return (result.decision, result.outcome_category, result.deny_reason, result.reason,
            result.data, [e.reason for e in result.events])


@pytest.mark.parametrize("fields", [None, ["secret"], ["public"], ["public", "secret"]])
@pytest.mark.parametrize("kind, base", [("Doc", {"public": "p"}), ("Doc", {}), ("Note", {})])
def test_p3_p4_a_read_does_not_vary_with_a_protected_field_being_set(kind, base, fields):
    world = World(field_access={"secret": HIDDEN})
    world.types.register(_only_secret_type())
    world.adapter.supports = lambda name: name in ("Doc", "SubDoc", "Note")
    reader = world.actor("reader", ALL_CAPS - {"f.a"})
    world.create("unset", dict(base), kind=kind)
    world.create("set", {**base, "secret": "s"}, kind=kind)
    command = lambda identity: ReadObject(identity, fields=fields) if fields else ReadObject(identity)
    unset = world.runtime.execute(command("unset"), actor=reader)
    held = world.runtime.execute(command("set"), actor=reader)
    assert _answer(unset) == _answer(held)


def test_p3_p4_a_type_with_nothing_readable_refuses_the_read():
    world = World()
    world.types.register(_only_secret_type())
    world.adapter.supports = lambda name: name == "Note"
    reader = world.actor("reader", ALL_CAPS - {"f.a"})
    world.create("unset", {}, kind="Note")
    result = world.runtime.execute(ReadObject("unset"), actor=reader)
    assert result.deny_reason == DenyReason.READ_NOT_AUTHORIZED.value
    assert world.runtime.execute(ReadObject("unset"), actor=world.owner).decision == Decision.ALLOW


def test_p3_a_filter_that_denies_everything_still_refuses_the_read():
    world = World()
    world.create("d", {"public": "p"})
    world.adapter.filter_read_data = lambda obj, definition, actor, fields: ({}, sorted(obj.data))
    result = world.runtime.execute(ReadObject("d"), actor=world.owner)
    assert result.deny_reason == DenyReason.READ_NOT_AUTHORIZED.value


# --- Adapter and provider output --------------------------------------

def _cycle():
    value: dict = {}
    value["self"] = value
    return value


NO_JSON = {"nan": float("nan"), "inf": float("inf"), "object": object(), "cycle": _cycle(),
           "int-key": {1: "x"}}
SURROGATE = "bad\ud800"


def _proposing(world, *, update=None, metadata=None):
    def execute(obj, command, context):
        links = [] if metadata is None else [
            Relationship(source_id=obj.id, relation="near", target_id="x", metadata={"m": "ok"})
            .model_copy(update={"metadata": metadata})]
        return AdapterExecuteResult(
            success=True, object=obj.model_copy(update=update or {}), relationships=links)

    world.adapter.adapter_execute = execute


def _refused(world, code):
    before = world.canonical()
    stored = world.store.get("d")
    result = world.runtime.execute(Command("update", "d"), actor=world.owner)
    assert (result.decision, result.deny_reason) == (Decision.DENY, code.value)
    assert world.canonical() == before
    assert world.store.get("d") == stored
    # The adapter said it acted, so this is kept as any refused result is.
    assert [r["outcome"] for r in world.runtime.uncommitted_changes()] == ["effect_not_committed"]


@pytest.fixture
def bound():
    world = World()
    world.create("d", {"public": "p"})
    obj = world.store.get("d")
    world.store.save(obj.model_copy(update={"metadata": {"provider_binding": {"provider": "t"}}}))
    return world


@pytest.mark.parametrize("name", NO_JSON)
@pytest.mark.parametrize("slot", ["policy", "contract", "relationship"])
def test_p5_p6_a_value_with_no_json_form_is_refused(bound, slot, name):
    value = {"v": NO_JSON[name]}
    _proposing(bound, **({"metadata": value} if slot == "relationship" else {"update": {slot: value}}))
    _refused(bound, DenyReason.ADAPTER_RESULT_INVALID)


@pytest.mark.parametrize("update", [{"policy": None}, {"contract": ["x"]}, {"storage_ref": 5}])
def test_p5_p6_a_slot_of_the_wrong_shape_is_refused(bound, update):
    _proposing(bound, update=update)
    _refused(bound, DenyReason.ADAPTER_RESULT_INVALID)


@pytest.mark.parametrize("slot", ["policy", "contract", "storage_ref", "relationship"])
def test_p5_p6_invalid_text_is_refused(bound, slot):
    if slot == "relationship":
        _proposing(bound, metadata={"v": SURROGATE})
    else:
        _proposing(bound, update={slot: SURROGATE if slot == "storage_ref" else {"v": SURROGATE}})
    _refused(bound, DenyReason.SCHEMA_INVALID)


def test_p5_json_values_in_every_slot_are_accepted(bound):
    _proposing(bound, update={"policy": {"a": [1]}, "contract": {"b": None}, "storage_ref": "ref"},
               metadata={"w": 1.5})
    assert bound.runtime.execute(Command("update", "d"), actor=bound.owner).decision == Decision.ALLOW


@pytest.mark.parametrize("name", NO_JSON)
def test_p5_p6_a_provider_view_with_no_json_form_is_not_kept(name):
    world = World()
    world.create("d", {"public": "p"})
    world.adapter.provider_view["d"] = {"public": NO_JSON[name]}
    assert "_provider_observed" not in world.runtime.materialize("d").metadata
    assert "_provider_observed" not in world.store.get("d").metadata
    assert world.runtime.execute(ReadObject("d"), actor=world.owner).decision == Decision.ALLOW
    finished = world.runtime.execute(TransitionState("d", "finish"), actor=world.owner)
    assert finished.decision == Decision.ALLOW, finished.reason


# --- Query by state ---------------------------------------------------

def _loads(world):
    calls = []
    load = world.adapter.load
    world.adapter.load = lambda obj, context: (calls.append(obj.id), load(obj, context))[1]
    return calls


@pytest.mark.parametrize("state", ["open", "done"])
@pytest.mark.parametrize("subtypes", [False, True])
def test_p3_a_hidden_state_causes_no_load_and_no_write(state, subtypes):
    world = World(field_access={"state": HIDDEN}, sub_access={"state": HIDDEN})
    reader = world.actor("reader", ALL_CAPS - {"f.a"})
    world.create("d", {"public": "p"})
    world.create("s", {"public": "p"}, kind="SubDoc")
    world.runtime.execute(TransitionState("d", "finish"), actor=world.owner)
    world.adapter.provider_view.update(d={"public": "seen"}, s={"public": "seen"})
    calls = _loads(world)
    assert world.runtime.query(reader, object_type="Doc", state=state,
                               include_subtypes=subtypes) == []
    assert calls == []
    assert "_provider_observed" not in world.store.get("d").metadata
    assert "_provider_observed" not in world.store.get("s").metadata


def test_p3_a_readable_state_is_still_matched():
    world = World(field_access={"state": HIDDEN})
    world.create("d", {"public": "p"})
    assert [o.id for o in world.runtime.query(world.owner, object_type="Doc", state="open")] == ["d"]


@pytest.mark.parametrize("arguments", [
    {"state": SURROGATE}, {"object_type": SURROGATE}, {"object_type": "Doc", "state": SURROGATE},
    {"object_types": ["Doc", SURROGATE]}, {"object_types": ["Doc"], "state": SURROGATE},
    {"object_type": SURROGATE, "include_subtypes": True},
])
def test_p5_a_query_filter_that_is_not_text_is_refused(arguments):
    world = World()
    world.create("d", {"public": "p"})
    calls = _loads(world)
    with pytest.raises(ValueError) as refused:
        world.runtime.query(world.owner, **arguments)
    assert getattr(refused.value, "code", None) == DenyReason.SCHEMA_INVALID.value
    assert calls == []


@pytest.mark.parametrize("name", ["state", "object_type"])
def test_p5_the_query_tool_refuses_a_filter_that_is_not_text(name):
    world = World()
    world.app("app", ALL_CAPS)
    world.mandate("m", world.owner, world.owner, ALL_CAPS - {"interchange.import"}, purposes=["p"])
    tools = GovernedAgentTools(GovernedAgentSession(
        world.runtime, actor=world.owner, application_id="app", mandate_id="m", purpose="p"))
    result = tools.execute(ToolCall(id="1", name="query_objects", arguments={"object_type": "Doc", name: SURROGATE}))
    assert not result.success and result.schema_rejected
    assert result.reason == DenyReason.SCHEMA_INVALID.value


# --- Traversal past the object limit ----------------------------------

def test_p11_no_edge_is_examined_after_the_object_limit_cuts_off():
    world = World()
    for identity in ["root", "a", "b", "c", "d", "e", "f"]:
        world.create(identity, {"public": "p"})
    for source, target in [("root", "a"), ("root", "b"), ("root", "c"), ("root", "d"),
                           ("a", "d"), ("b", "e"), ("c", "f")]:
        result = world.runtime.execute(AddRelationship(source, "near", target), actor=world.owner)
        assert result.decision == Decision.ALLOW, result.reason
    world.runtime._traversal._limits = Limits(max_traversal_objects=3)
    examined = []
    listing = world.store.list_for_source
    world.store.list_for_source = lambda identity: (examined.append(identity), listing(identity))[1]
    walk, taken = world.runtime._traversal._neighbors, []

    def counted(identity):
        for edge in walk(identity):
            taken.append(edge[1])
            yield edge

    world.runtime._traversal._neighbors = counted
    found = world.runtime.traverse(world.owner, "root")
    assert [r.object.id for r in found] == ["root", "a", "b"]
    # The third neighbour shows the cut-off; the fourth is never taken.
    assert len(taken) == 3
    assert found.truncated
    assert examined == ["root"]


def test_p11_a_graph_of_exactly_the_limit_is_not_reported_as_cut_off():
    world = World()
    for identity in ["root", "a", "b"]:
        world.create(identity, {"public": "p"})
    for target in ["a", "b"]:
        world.runtime.execute(AddRelationship("root", "near", target), actor=world.owner)
    world.runtime._traversal._limits = Limits(max_traversal_objects=3)
    found = world.runtime.traverse(world.owner, "root")
    assert len(found) == 3 and not found.truncated
