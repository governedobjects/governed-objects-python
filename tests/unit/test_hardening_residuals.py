# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Specific cases behind the hardening properties. Each test names the
threat-model property it protects."""
from dataclasses import replace

import pytest

from governed_objects.domain.command import (
    AddRelationship, Command, CreateObject, ReadObject, RemoveRelationship, TransitionState,
)
from governed_objects.domain.command_context import CommandContext
from governed_objects.events.replay import ReplayRefused
from governed_objects.idempotency import store as idempotency
from governed_objects.interchange.importer import MALFORMED_ARTIFACT, ImportRefused
from governed_objects.observations.models import ExternalObservation, FieldChange
from governed_objects.providers.errors import ProviderProjectionUnsupported
from governed_objects.relationships.sync import RelationshipSyncService
from governed_objects.types.registry import TypeRegistry, load_type_definition
from governed_objects.types.schema import FieldAccessRule
from tests.fixtures.providers import build_scenario
from tests.property.test_p5_p6_p9_validity import valid_bundle
from tests.property.world import ALL_CAPS, World


@pytest.fixture
def world():
    value = World(governed=True)
    value.create("d", {"public": "p", "secret": "s"}, relationships=[{"relation": "near", "target_id": "e"}])
    value.create("e")
    yield value
    value.close()


# --- P3: field rules in type definitions --------------------------------------

PARENT = """
kind: Base
version: "1"
schema: {ssn: string}
field_access: {ssn: {read: [pii.read]}}
"""


@pytest.mark.parametrize("child", ["{read: []}", "{read: [other.read]}", "{read: [pii.read]}", "{}"])
def test_p3_a_yaml_subtype_cannot_loosen_a_field_rule(tmp_path, child):
    (tmp_path / "Base.yaml").write_text(PARENT)
    (tmp_path / "Sub.yaml").write_text(f"kind: Sub\nextends: Base\nfield_access: {{ssn: {child}}}\n")
    types = TypeRegistry()
    types.load_directory(tmp_path)
    for definition in (types.get("Sub"), load_type_definition(tmp_path / "Sub.yaml")):
        rule = definition.field_access["ssn"].read
        # Either nobody, or at least what the parent demands.
        assert rule == [] or "pii.read" in rule, rule
        if child in ("{read: []}", "{}"):
            assert rule == []


# --- P5 / P6: the internal relationship helper -------------------------------

def test_p5_no_helper_overwrites_a_relationship_outside_a_governed_operation():
    assert not hasattr(RelationshipSyncService, "add_local_relationship")


# --- P5 / P9: direct import structures ----------------------------------------

@pytest.mark.parametrize("index", [0, 2, 3])
def test_p5_p9_an_entry_without_its_post_image_is_refused(world, index):
    bundle = valid_bundle("t")
    obj = bundle.objects[0]
    history = list(obj.history)
    assert history[index].post_image is not None
    history[index] = replace(history[index], post_image=None)
    bundle = replace(bundle, objects=(replace(obj, history=tuple(history)),))
    before = world.store.dump_tables()
    with pytest.raises(ImportRefused) as refusal:
        world.runtime.import_interchange_bundle(bundle, actor=world.owner)
    assert refusal.value.code == MALFORMED_ARTIFACT and world.store.dump_tables() == before


# --- P7: direct relationship reconstruction -----------------------------------

def test_p7_relationship_reconstruction_refuses_a_foreign_source(world):
    assert world.runtime.execute(AddRelationship("d", "far", "e"), actor=world.owner).decision == "ALLOW"
    event = world.store.list_accepted_for_object("d")[-1]
    details = {**event.details, "source_id": "e"}
    world.store._conn.execute("UPDATE events SET details_json = ? WHERE event_id = ?",
                              (__import__("json").dumps(details), event.event_id))
    world.store._conn.commit()
    with pytest.raises(ReplayRefused):
        world.runtime._replayer.reconstruct_relationships("d")


# --- P2: delegation declarations ----------------------------------------------

def test_p2_an_empty_purpose_intersection_cannot_be_delegated_further(world):
    people = [world.actor(f"a{i}", ALL_CAPS) for i in range(4)]
    assert world.mandate("p", people[0], people[1], {"doc.read"}, purposes=["one"]).decision == "ALLOW"
    assert world.mandate("c", people[1], people[2], {"doc.read"}, parent="p",
                         purposes=["one"]).decision == "ALLOW"
    # The parent's declaration is changed under the child: nothing is left.
    parent = world.store.get("p")
    world.store.save(parent.model_copy(update={"data": {**parent.data, "purposes": ["two"]}}))
    resolved = world.runtime.mandate_resolver.resolve_authority("c")
    assert resolved.purpose_restricted and not resolved.purposes
    from governed_objects.delegation.validator import DelegationSpec

    verdict = world.runtime._delegation_validator.validate(
        principal=people[2], parent_mandate=resolved,
        spec=DelegationSpec(frozenset({"doc.read"}), resolved.scope.bounds[0], frozenset(), None, None))
    assert not verdict.valid and "PURPOSE_EXPANSION" in [v.value for v in verdict.violations]


@pytest.mark.parametrize("scope", [
    {"object_ids": ["d"]},
    {"relationship_constraints": [{"relation": "near", "target_id": "e"}]},
])
def test_p1_p2_a_direct_create_cannot_omit_scope_relationships(world, scope):
    issuer = world.actor("issuer", ALL_CAPS)
    before = world.canonical()
    result = world.runtime.execute(CreateObject(
        "m", "DelegatedMandate", {"capabilities": ["doc.read"], "scope": scope},
        relationships=[{"relation": "delegated_by", "target_id": "issuer"},
                       {"relation": "delegated_to", "target_id": "owner"}]), actor=issuer)
    assert result.decision == "DENY" and world.canonical() == before


# --- P8: preconditions and receipts -------------------------------------------

@pytest.mark.parametrize("value", [True, False, 1.0, "1"])
@pytest.mark.parametrize("command", [
    TransitionState("d", "finish"), AddRelationship("d", "far", "e"), RemoveRelationship("d", "near", "e")])
def test_p6_p8_a_non_integer_precondition_is_refused(world, value, command):
    before = world.canonical()
    result = world.runtime.execute(command, actor=world.owner,
                                   command_context=CommandContext(expected_version=value))
    assert result.outcome_category == "SEMANTICALLY_INVALID" and world.canonical() == before


UNUSABLE = {"list": [None], "bytes": b"", "wide-integer": 2**63, "huge-integer": 10**5000}


@pytest.mark.parametrize("value", list(UNUSABLE))
@pytest.mark.parametrize("name", ["application_id", "mandate_id", "purpose"])
def test_p1_p6_a_context_reference_that_is_not_text_is_refused(world, name, value):
    before = world.canonical()
    result = world.runtime.execute(RemoveRelationship("d", "near", "e"), actor=world.owner,
                                   command_context=CommandContext(**{name: UNUSABLE[value]}))
    assert result.outcome_category == "SEMANTICALLY_INVALID" and world.canonical() == before


def test_p6_p8_a_receipt_of_a_conditional_request_never_answers_an_unconditional_one(world, monkeypatch):
    """0.3.0 left ``expected_version`` out of the fingerprint, so its receipt
    for a conditional request looks like one for an unconditional request."""
    current = idempotency.request_fingerprint
    from governed_objects.runtime import runtime as module

    def as_0_3_0(command, actor, context):
        return current(command, actor, replace(context, expected_version=None))

    monkeypatch.setattr(module, "request_fingerprint", as_0_3_0)
    command = Command("update", "d", payload={"set": {"public": "next"}})
    conditional = CommandContext(idempotency_key="k", expected_version=1)
    assert world.runtime.execute(command, actor=world.owner, command_context=conditional).decision == "ALLOW"
    monkeypatch.setattr(module, "request_fingerprint", current)
    before = world.canonical()
    result = world.runtime.execute(command, actor=world.owner,
                                   command_context=CommandContext(idempotency_key="k"))
    assert result.deny_reason == "IDEMPOTENCY_KEY_REUSED" and world.canonical() == before


def test_p8_an_unconditional_retry_still_replays(world):
    command = Command("update", "d", payload={"set": {"public": "next"}})
    context = CommandContext(idempotency_key="k")
    first = world.runtime.execute(command, actor=world.owner, command_context=context)
    again = world.runtime.execute(command, actor=world.owner, command_context=context)
    assert (again.decision, again.object_version) == ("ALLOW", first.object_version)
    assert len(world.store.list_accepted_for_object("d")) == 2


# --- P4: add relationship authorizes first ------------------------------------

@pytest.mark.parametrize("command", [
    AddRelationship("d", "near", "x"), RemoveRelationship("d", "near", "e"), TransitionState("d", "finish")])
def test_p4_a_reader_is_still_told_why_a_mutation_is_denied(world, command):
    reader = world.actor("reader", ["doc.read"])
    result = world.runtime.execute(command, actor=reader)
    assert (result.outcome_category, result.deny_reason) == (
        "AUTHORIZATION_DENIED", "ACTOR_CAPABILITY_MISSING")

def test_p4_add_relationship_does_not_reveal_type_version_support(world):
    stranger = world.actor("stranger", [])
    world.store.save(world.store.get("d").model_copy(update={"type_version": "older"}))
    results = [world.runtime.execute(command, actor=stranger) for command in (
        AddRelationship("d", "near", "x"), RemoveRelationship("d", "near", "e"),
        TransitionState("d", "finish"))]
    assert {(r.outcome_category, r.deny_reason) for r in results} == {
        ("AUTHORIZATION_DENIED", "READ_NOT_AUTHORIZED")}
    assert all(r.validation_checks == [] and r.events == [] for r in results)


# --- P1 / P7: outbound repair scope -------------------------------------------

def _drifted(tmp_path, mode):
    scenario = build_scenario(tmp_path / "cell.db")
    definition = scenario.types.get(scenario.type_kind) if hasattr(scenario, "type_kind") else None
    from tests.fixtures.providers import KIND

    definition = scenario.types.get(KIND)
    definition.extra["authority"] = {"fields": {"value": mode, "state": "CANONICAL_AUTHORITATIVE"}}
    return scenario


@pytest.mark.parametrize("mode", ["REQUIRES_REVIEW", "PROVIDER_AUTO_ACCEPT"])
def test_p1_p7_repair_refuses_a_field_that_is_not_canonical_authoritative(tmp_path, mode):
    scenario = _drifted(tmp_path, "CANONICAL_AUTHORITATIVE")
    try:
        permitted = scenario.runtime.plan_repair("cell", fields=["value"])
        scenario.types.get(permitted.type_identity).extra["authority"]["fields"]["value"] = mode
        with pytest.raises(ProviderProjectionUnsupported):
            scenario.runtime.plan_repair("cell", fields=["value"])
        result = scenario.runtime.apply_repair(permitted)
        assert result.status != "APPLIED" and scenario.provider.writes == []
    finally:
        scenario.store.close()


def test_p1_p7_a_review_that_keeps_the_canonical_value_permits_repair(tmp_path):
    scenario = _drifted(tmp_path, "REQUIRES_REVIEW")
    try:
        pending = scenario.runtime.ingest_observation(ExternalObservation(
            object_id="cell", provider_name=scenario.provider.name, external_id="wire-id",
            changes={"value": FieldChange(observed="drift")}))
        assert pending.review_case_id
        with pytest.raises(ProviderProjectionUnsupported):
            scenario.runtime.plan_repair("cell", fields=["value"])
        scenario.runtime.resolve_review(pending.review_case_id, resolution="KEEP_CANONICAL",
                                        resolved_by="reviewer")
        assert scenario.provider.records["wire-id"]["signal"] == "accepted"
    finally:
        scenario.store.close()


# --- P3: rules are enforced without a custom adapter --------------------------

def test_p3_field_rules_apply_to_a_type_without_a_custom_adapter():
    from governed_objects.adapters.mandate import MandateAdapter

    value = World(field_access={"secret": FieldAccessRule(read=["f.a"])})
    try:
        value.create("d", {"public": "p", "secret": "s"})
        reader = value.actor("reader", ["doc.read"])
        assert value.runtime.execute(ReadObject("d"), actor=reader).data == {"public": "p"}
        assert [o.data for o in value.runtime.query(reader)] == [{"public": "p"}]
        assert value.runtime.materialize("d", reader).data == {"public": "p"}
    finally:
        value.close()


def test_p3_a_custom_filter_receives_effective_authority_and_cannot_restore_a_field():
    value = World(field_access={"secret": FieldAccessRule(read=["f.a"])})
    seen = []
    try:
        def filtering(obj, definition, actor, fields):
            seen.append(set(actor.capabilities))
            return {**obj.data, "secret": "put back"}, []

        value.adapter.filter_read_data = filtering
        value.create("d", {"public": "p", "secret": "s"})
        reader = value.actor("reader", ["doc.read", "doc.write", "f.b"])
        application = value.app("narrow", ["doc.read", "unheld"])
        seen.clear()
        result = value.runtime.execute(ReadObject("d"), actor=reader,
                                       command_context=CommandContext(application_id=application))
        assert result.data == {"public": "p"}
        assert seen and all(capabilities == {"doc.read"} for capabilities in seen)
    finally:
        value.close()


def test_p3_a_service_built_on_its_own_still_applies_the_adapter_filter(world):
    from governed_objects.query.service import QueryService
    from governed_objects.query.traversal import GraphTraversalService

    world.adapter.filter_read_data = lambda obj, definition, actor, fields: ({}, sorted(obj.data))
    runtime = world.runtime
    parts = (runtime._materializer, runtime.context)
    query = QueryService(world.store, world.types, runtime._policy, *parts)
    walk = GraphTraversalService(world.store, world.types, runtime._policy, None, *parts)
    assert {repr(o.data) for o in query.query(world.owner)} == {"{}"}
    assert {repr(r.object.data) for r in walk.traverse(world.owner, "d")} == {"{}"}


def test_p3_materialize_for_a_requester_requires_read_authority(world):
    stranger = world.actor("stranger", [])
    assert world.runtime.materialize("d", stranger) is None
    assert world.runtime.materialize("d").data["secret"] == "s"
