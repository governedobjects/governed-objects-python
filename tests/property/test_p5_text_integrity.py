# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""P5: nothing that is not Unicode text (a str holding half a surrogate pair)
is accepted by any write path, and none is exported."""
import pytest

from governed_objects.adapters.context import AdapterExecuteResult
from governed_objects.domain.command import (
    AddRelationship, Command, CreateObject, TransitionState,
)
from governed_objects.domain.command_context import CommandContext
from governed_objects.domain.models import Actor, ActorType, Decision, Relationship
from governed_objects.interchange.export import ExportRefused
from governed_objects.observations.models import ExternalObservation, FieldChange
from governed_objects.providers.binding import ProviderBinding
from governed_objects.registration.service import RegistrationRefused
from governed_objects.types.schema import ObjectTypeDefinition
from governed_objects.types.registry import TypeRegistry
from tests.fixtures.providers import build_scenario
from tests.property.world import ALL_CAPS, World, doc_definition

BAD = "a\ud800b"


@pytest.fixture
def world():
    world = World(governed=True)
    world.create("d", {"public": "p"})
    yield world
    world.close()


def unchanged_and_invalid(world, command, **kwargs):
    before = world.canonical()
    kwargs.setdefault("actor", world.owner)
    result = world.runtime.execute(command, **kwargs)
    assert (result.decision, result.outcome_category) == (Decision.DENY, "SEMANTICALLY_INVALID")
    assert world.canonical() == before


COMMANDS = {
    "identity": CreateObject(BAD, "Doc", {"public": "p"}),
    "data value": CreateObject("n", "Doc", {"public": BAD}),
    "data key": CreateObject("n", "Doc", {BAD: "p"}),
    "nested data": CreateObject("n", "Doc", {"public": ["x", {"y": BAD}]}),
    "metadata": CreateObject("n", "Doc", {"public": "p"}, metadata={"m": BAD}),
    "create target": CreateObject("n", "Doc", {"public": "p"},
                                  relationships=[{"relation": "near", "target_id": BAD}]),
    "update": Command("update", "d", payload={"set": {"public": BAD}}),
    "relation": AddRelationship("d", BAD, "x"),
    "target": AddRelationship("d", "near", BAD),
    "target type": AddRelationship("d", "near", "x", target_type=BAD),
    "action": TransitionState("d", BAD),
}


@pytest.mark.parametrize("name", sorted(COMMANDS))
def test_p5_a_command_holding_it_is_semantically_invalid(world, name):
    unchanged_and_invalid(world, COMMANDS[name])


@pytest.mark.parametrize("command", [
    CreateObject("n", "Doc", {"public": "p"}), TransitionState("d", "finish"), AddRelationship("d", "near", "x"),
], ids=["create", "finish", "add"])
def test_p5_an_actor_identity_holding_it_is_semantically_invalid(world, command):
    actor = Actor(id=BAD, type=ActorType.SERVICE, capabilities=sorted(ALL_CAPS))
    unchanged_and_invalid(world, command, actor=actor)


def test_p5_a_context_holding_it_is_semantically_invalid(world):
    unchanged_and_invalid(world, TransitionState("d", "finish"),
                          command_context=CommandContext(correlation_id=BAD))


@pytest.mark.parametrize("where", ["data", "metadata", "state", "relationship"])
def test_p5_p6_an_adapter_result_holding_it_is_refused(world, where):
    execute = world.adapter.adapter_execute

    def spoiled(obj, command, context):
        result = execute(obj, command, context)
        update = {
            "data": {"data": {"public": BAD}},
            "metadata": {"metadata": {**obj.metadata, "m": BAD}},
            "state": {"state": BAD},
            "relationship": {},
        }[where]
        edges = [Relationship(source_id="d", relation="far", target_id="x", metadata={"m": BAD})]
        return AdapterExecuteResult(success=True, object=result.object.model_copy(update=update),
                                    relationships=edges if where == "relationship" else [])

    world.adapter.adapter_execute = spoiled
    unchanged_and_invalid(world, Command("update", "d", payload={"set": {"public": "fine"}}))


@pytest.mark.parametrize("change", [
    {"changes": {"value": FieldChange(observed=BAD)}},
    {"changes": {BAD: FieldChange(observed="x")}},
    {"state_change": FieldChange(observed=BAD)},
    {"provider_actor_id": BAD, "changes": {"value": FieldChange(observed="x")}},
], ids=["value", "field", "state", "actor"])
def test_p5_p6_an_observation_holding_it_is_rejected(tmp_path, change):
    cell = build_scenario(tmp_path / "cell.db")
    before = cell.store.dump_tables()
    result = cell.runtime.ingest_observation(ExternalObservation(
        object_id="cell", provider_name="p", external_id="e", **change))
    assert (result.decision, result.reason) == ("REJECT", "CANDIDATE_INVALID")
    assert cell.store.dump_tables() == before
    cell.store.close()


def test_p5_registration_refuses_it(tmp_path):
    cell = build_scenario(tmp_path / "cell.db")
    kind = cell.store.get("cell").type
    for identity, binding in ((BAD, ProviderBinding()), ("other", ProviderBinding(external_id=BAD))):
        with pytest.raises(RegistrationRefused):
            cell.runtime.registration.register_with_binding(
                identity, kind, binding, context=cell.runtime.context)
    assert [o.id for o in cell.store.list_all()] == ["cell"]
    cell.store.close()


@pytest.mark.parametrize("column, value", [
    ("objects SET data_json", '{"title": "a\\ud800b"}'),
    ("events SET details_json", '{"data": {"title": "a\\ud800b"}}'),
])
def test_p5_p9_export_refuses_what_an_earlier_release_stored(world, column, value):
    assert world.runtime.execute(
        CreateObject("i", "Item", {"title": "t"}), actor=world.owner).decision == Decision.ALLOW
    key = "id" if column.startswith("objects") else "object_id"
    world.store._conn.execute(f"UPDATE {column} = ? WHERE {key} = 'i'", (value,))
    world.store._conn.commit()
    with pytest.raises(ExportRefused):
        world.runtime.export_interchange_bundle(["i"], actor=world.owner, closed=False)


DEFINITIONS = {
    "kind": {"kind": BAD},
    "type version": {"type_version": BAD},
    "initial state": {"initial_state": BAD, "states": {}},
    "state": {"states": {"open": {}, BAD: {}}},
    "transition": {"states": {"open": {"transitions": {BAD: "open"}}}},
    "field": {"schema": {BAD: {"type": "string"}}},
    "action": {"actions": {BAD: {}}},
    "capability": {"read_requires": [BAD]},
    "relationship type": {"extra": {"relationship_types": [BAD]}},
}


@pytest.mark.parametrize("name", sorted(DEFINITIONS))
def test_p5_a_type_definition_holding_it_is_not_registered(name):
    types = TypeRegistry()
    types.register(doc_definition())
    held = types.get("Doc")
    values = {"kind": "Doc", "initial_state": "open", "states": {"open": {}}, **DEFINITIONS[name]}
    with pytest.raises(ValueError):
        types.register(ObjectTypeDefinition(**values))
    assert types.list_types() == ["Doc"] and types.get("Doc") is held


def stored_by_an_earlier_release(world):
    world.store._conn.execute(
        "UPDATE objects SET data_json = ? WHERE id = 'd'", ('{"public": "p", "secret": "a\\ud800b"}',))
    world.store._conn.commit()


def test_p5_p6_a_runtime_handled_transition_does_not_copy_it_into_history(world):
    stored_by_an_earlier_release(world)
    unchanged_and_invalid(world, TransitionState("d", "finish"))


def test_p5_p6_an_accepted_observation_does_not_copy_it_into_history(world):
    stored_by_an_earlier_release(world)
    before = world.canonical()
    result = world.runtime.ingest_observation(ExternalObservation(
        object_id="d", provider_name="p", external_id="e",
        changes={"public": FieldChange(observed="new")}))
    assert (result.decision, result.reason) == ("REJECT", "CANDIDATE_INVALID")
    assert world.canonical() == before


def test_p5_p6_an_accepted_review_does_not_copy_it_into_history(world):
    world.types.get("Doc").extra["authority"]["fields"]["public"] = "REQUIRES_REVIEW"
    case = world.runtime.ingest_observation(ExternalObservation(
        object_id="d", provider_name="p", external_id="e",
        changes={"public": FieldChange(observed="new")})).review_case_id
    assert case
    stored_by_an_earlier_release(world)
    before = world.canonical()
    result = world.runtime.resolve_review(case, resolution="ACCEPT_EXTERNAL", resolved_by="r")
    assert (result.decision, result.reason) == ("REJECT", "CANDIDATE_INVALID")
    assert world.canonical() == before
