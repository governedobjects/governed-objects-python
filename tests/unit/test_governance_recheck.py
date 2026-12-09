# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""A restored object's governance reference must still resolve for any governed
operation on it (PRC-GOV-001; threat-model properties P1 and P9). Locally
created objects follow the current governance configuration."""
import pytest

from governed_objects.domain.command import (
    AddRelationship, Command, CreateObject, ReadObject, RemoveRelationship, TransitionState,
)
from governed_objects.domain.command_context import CommandContext
from governed_objects.interchange.export import ExportRefused
from governed_objects.observations.models import ExternalObservation, FieldChange
from governed_objects.policy.context import AuthorizationContext
from tests.property.test_p5_p6_p9_validity import valid_bundle
from tests.property.world import ALL_CAPS, REFERENCE, World

BROKEN = {
    "rotated": {(kind, "1"): "world-governance/2" for kind in ("Doc", "Item", "DelegatedMandate")},
    "removed": {},
}


@pytest.fixture
def world():
    value = World(governed=True)
    value.world_references = dict(value.governance._references)
    value.runtime.import_interchange_bundle(valid_bundle("t", effects=("add", "edit")), actor=value.owner)
    value.create("d", relationships=[{"relation": "near", "target_id": "e"}])
    value.create("e")
    yield value
    value.close()


@pytest.fixture(params=sorted(BROKEN))
def broken(world, request):
    world.governance._references = dict(BROKEN[request.param])
    return world


# "t" is restored; "d" and "e" are created here.
OPERATIONS = {
    "transition": TransitionState("t", "send"),
    "state": Command("edit", "t", payload={"set": {"title": "z"}}),
    "add": AddRelationship("t", "near", "z"),
    "remove": RemoveRelationship("t", "near", "y"),
    "read": ReadObject("t"),
}
LOCAL = {
    "transition": TransitionState("d", "finish"),
    "state": Command("update", "d", payload={"set": {"public": "z"}}),
    "add": AddRelationship("d", "near", "z"),
    "remove": RemoveRelationship("d", "near", "e"),
    "read": ReadObject("d"),
}


@pytest.mark.parametrize("name", sorted(OPERATIONS))
def test_p1_p9_an_unresolved_reference_refuses_the_operation(broken, name):
    before = broken.canonical()
    result = broken.runtime.execute(OPERATIONS[name], actor=broken.owner)
    assert result.decision == "DENY" and result.outcome_category == "AUTHORIZATION_DENIED", result
    assert result.data == {} and result.object_version is None
    assert broken.canonical() == before


@pytest.mark.parametrize("name", sorted(LOCAL))
def test_p1_p9_a_reference_change_does_not_block_a_local_object(broken, name):
    assert broken.store.get("d").governance_reference == REFERENCE
    result = broken.runtime.execute(LOCAL[name], actor=broken.owner)
    assert result.decision == "ALLOW", result
    # The reference recorded at creation is left as it was.
    assert broken.store.get("d").governance_reference == REFERENCE


def test_p9_a_local_object_stays_visible_exportable_and_observable(broken):
    runtime, owner = broken.runtime, broken.owner
    assert {o.id for o in runtime.query(owner)} == {"d", "e"}
    assert [r.object.id for r in runtime.traverse(owner, "d")] == ["d", "e"]
    assert runtime.materialize("d", owner) is not None and runtime.read_history(owner, "d")
    result = runtime.ingest_observation(ExternalObservation(
        object_id="d", provider_name="p", external_id="d",
        changes={"public": FieldChange(observed="x")}))
    assert result.decision == "ACCEPT", result.reason


def test_p3_p9_graph_reads_and_history_omit_unresolved_objects(broken):
    runtime, owner = broken.runtime, broken.owner
    assert "t" not in {o.id for o in runtime.query(owner)}
    assert runtime.traverse(owner, "t") == [] and runtime.related(owner, "t") == []
    assert runtime.materialize("t", owner) is None
    assert runtime.read_history(owner, "t") == []


def test_p9_export_refuses_an_unresolved_reference(broken):
    with pytest.raises(ExportRefused) as refusal:
        broken.runtime.export_interchange_bundle(["t"], actor=broken.owner, closed=False)
    assert refusal.value.code == "AUTHORIZATION_DENIED"


def test_p1_p9_an_idempotent_retry_is_not_answered_under_an_unresolved_reference(world):
    context = CommandContext(idempotency_key="k")
    command = TransitionState("t", "send")
    assert world.runtime.execute(command, actor=world.owner, command_context=context).decision == "ALLOW"
    world.governance._references = {}
    assert world.runtime.execute(command, actor=world.owner, command_context=context).decision == "DENY"


def test_p9_the_object_is_usable_again_when_the_reference_resolves(world):
    world.governance._references = {}
    assert world.runtime.execute(ReadObject("t"), actor=world.owner).decision == "DENY"
    world.governance._references = dict(world.world_references)
    assert world.runtime.execute(TransitionState("t", "send"), actor=world.owner).decision == "ALLOW"


def test_p1_a_runtime_without_governance_cannot_resolve_a_restored_reference(world):
    world.runtime._gate.governance = None
    assert world.runtime.execute(ReadObject("t"), actor=world.owner).decision == "DENY"
    assert world.runtime.execute(ReadObject("d"), actor=world.owner).decision == "ALLOW"


def test_p9_a_restored_object_without_a_reference_is_refused(world):
    world.store.save(world.store.get("t").model_copy(update={"governance_reference": None}))
    assert world.runtime.execute(ReadObject("t"), actor=world.owner).decision == "DENY"


def test_p4_an_unauthorized_requester_sees_no_difference(world):
    stranger = world.actor("stranger", [])
    first = world.runtime.execute(TransitionState("t", "send"), actor=stranger)
    world.governance._references = {}
    second = world.runtime.execute(TransitionState("t", "send"), actor=stranger)
    assert (first.deny_reason, first.reason, first.outcome_category) == (
        second.deny_reason, second.reason, second.outcome_category)


def test_p1_p2_a_mandate_with_an_unresolved_reference_gives_no_authority(world):
    issuer = world.actor("issuer", ALL_CAPS)
    subject = world.actor("subject", ALL_CAPS)
    assert world.mandate("m", issuer, subject, {"doc.read", "doc.finish"}).decision == "ALLOW"
    world.store.save(world.store.get("m").model_copy(update={"governance_reference": "gone/1"}))
    world.mark_restored("m")
    before = world.canonical()
    context = CommandContext(mandate_id="m")
    result = world.runtime.execute(TransitionState("d", "finish"), actor=subject, command_context=context)
    assert result.decision == "DENY" and world.canonical() == before
    with pytest.raises(ValueError):
        world.runtime.query(subject, auth=AuthorizationContext(mandate_id="m"))


def test_p1_p9_observations_are_not_accepted_under_an_unresolved_reference(world):
    world.governance._references = {}
    before = world.canonical()
    result = world.runtime.ingest_observation(ExternalObservation(
        object_id="t", provider_name="p", external_id="t",
        changes={"title": FieldChange(observed="x")}))
    assert result.decision == "REJECT" and result.reason == "GOVERNANCE_UNRESOLVED"
    assert world.canonical() == before


def test_p9_creation_still_records_the_current_reference(world):
    world.governance._references = {("Doc", "1"): "world-governance/2"}
    result = world.runtime.execute(CreateObject("f", "Doc", {}), actor=world.owner)
    assert result.decision == "ALLOW"
    assert world.store.get("f").governance_reference == "world-governance/2"
    assert world.runtime.execute(ReadObject("f"), actor=world.owner).decision == "ALLOW"
