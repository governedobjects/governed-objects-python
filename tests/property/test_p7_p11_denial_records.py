# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Records of refused requests: every one naming a stored object is kept with
its cause, apart from accepted history, within a bound whose overflow shows."""
import pytest

from governed_objects.domain.command import (
    AddRelationship, Command, CreateObject, ReadObject, TransitionState,
)
from governed_objects.domain.command_context import CommandContext
from governed_objects.domain.models import Actor, ActorType, Decision, GovernanceEvent
from governed_objects.limits import Limits
from tests.fixtures.reducers import SyntheticReducer
from tests.property.world import World


@pytest.fixture
def world():
    world = World(governed=True)
    world.create("d", {"public": "p"})
    yield world
    world.close()


STRANGER = Actor(id="stranger", type=ActorType.SERVICE)


def causes(world, identity="d"):
    return [(e.action, e.details.get("deny_reason")) for e in world.runtime.history(identity)
            if e.decision == Decision.DENY]


REQUESTS = {
    "read": ReadObject("d"),
    "update": Command("update", "d", payload={"set": {"public": "x"}}),
    "add": AddRelationship("d", "near", "x"),
    "create": CreateObject("d", "Doc", {"public": "p"}),
}


@pytest.mark.parametrize("context, cause", [
    ({"application_id": "nobody"}, "APPLICATION_UNKNOWN"),
    ({"mandate_id": "nothing"}, "MANDATE_UNKNOWN"),
])
@pytest.mark.parametrize("name", sorted(REQUESTS))
def test_p7_a_denial_for_an_unknown_context_is_recorded_once(world, name, context, cause):
    result = world.runtime.execute(
        REQUESTS[name], actor=world.owner, command_context=CommandContext(**context))
    assert result.decision == Decision.DENY and result.events == []
    assert causes(world) == [(REQUESTS[name].action, cause)]


@pytest.mark.parametrize("name", ["read", "update", "add"])
def test_p4_p7_the_record_keeps_the_cause_the_result_withholds(world, name):
    world.store.save(world.store.get("d").model_copy(update={"type_version": "999"}))
    result = world.runtime.execute(REQUESTS[name], actor=world.owner)
    assert result.deny_reason == "READ_NOT_AUTHORIZED" and result.events == []
    assert causes(world) == [(REQUESTS[name].action, "TYPE_VERSION_UNSUPPORTED")]


def test_p7_an_unreadable_read_and_a_taken_identity_are_recorded(world):
    world.runtime.execute(ReadObject("d"), actor=STRANGER)
    world.runtime.execute(REQUESTS["create"], actor=world.owner)
    assert [c for _, c in causes(world)] == ["ACTOR_CAPABILITY_MISSING", "IDENTITY_EXISTS"]


def test_p11_requests_for_unknown_objects_share_one_bounded_bucket(world):
    for command in (ReadObject("ghost"), TransitionState("ghost", "finish"), AddRelationship("ghost", "near", "x")):
        assert world.runtime.execute(command, actor=world.owner).deny_reason == "NOT_FOUND"
    assert world.runtime.history("ghost") == []
    named = [e.details["requested_object_id"] for e in world.runtime.history("")]
    assert named == ["ghost"] * 3


def small(**limits):
    world = World(governed=True)
    world.runtime._limits = Limits(**limits)
    world.create("a", {"public": "p"})
    world.create("b", {"public": "p"})
    return world


def deny(world, identity, times):
    for _ in range(times):
        world.runtime.execute(TransitionState(identity, "finish"), actor=STRANGER)


def records(world, identity):
    return [e for e in world.runtime.history(identity) if e.decision == Decision.DENY]


def test_p11_the_per_object_bound_holds_exactly_and_counts_what_it_drops():
    world = small(max_audit_records_per_object=5)
    deny(world, "a", 5)
    assert len(records(world, "a")) == 5 and world.runtime.audit_records_dropped() == 0
    deny(world, "a", 4)
    kept = records(world, "a")
    assert len(kept) == 5  # four records and the overflow record
    [overflow] = [e for e in kept if e.event_type == "audit.overflow"]
    assert overflow.details["dropped"] == 5
    assert world.runtime.audit_records_dropped("a") == world.runtime.audit_records_dropped() == 5
    assert [e.action for e in world.runtime.accepted_history("a")] == ["create"]
    world.close()


def test_p11_the_total_bound_drops_the_oldest_and_loses_no_count():
    world = small(max_audit_records=6)
    deny(world, "a", 4)
    deny(world, "b", 8)
    assert records(world, "a") == []
    assert len([e for e in records(world, "b") if e.event_type != "audit.overflow"]) == 6
    assert world.runtime.audit_records_dropped("b") == 2
    assert world.runtime.audit_records_dropped() == 6
    assert world.runtime.audit_records_dropped() + 6 == 4 + 8
    world.close()


def test_p11_overflow_records_do_not_accumulate_for_objects_with_nothing_left():
    world = small(max_audit_records=3, max_audit_records_per_object=2)
    for i in range(30):
        for _ in range(3):
            world.runtime.execute(CreateObject(f"n{i}", "Doc", {}), actor=STRANGER)
    assert len(world.store.dump_tables()["audit_events"]) <= 3 + 3 + 1
    held = [r for r in world.store.dump_tables()["audit_events"] if not r["overflow"]]
    assert world.runtime.audit_records_dropped() + len(held) == 90
    world.close()


def test_p11_one_record_cannot_hold_unbounded_caller_text(world):
    world.runtime.execute(
        TransitionState("d", "finish"), actor=STRANGER,
        command_context=CommandContext(correlation_id="c" * 1_000_000))
    [row] = [r for r in world.store.dump_tables()["audit_events"] if not r["overflow"]]
    assert len(row["event_json"]) < 20_000
    assert causes(world)[0][1] == "ACTOR_CAPABILITY_MISSING"


def legacy_denial(world):
    """A denial as earlier releases stored it, in the event ledger."""
    world.store.append(GovernanceEvent(
        object_id="i", object_type="Item", actor_id="stranger", actor_type="service",
        action="send", decision=Decision.DENY, event_type="object.send.denied",
        reason="denied", object_version=1))


def test_p7_p9_export_and_replay_ignore_denial_rows_left_in_the_ledger(world):
    world.runtime._extensions.register_reducer("Item", SyntheticReducer())
    assert world.runtime.execute(
        CreateObject("i", "Item", {"title": "t"}), actor=world.owner).decision == Decision.ALLOW

    def exported():
        return world.runtime.export_interchange_bundle(["i"], actor=world.owner, closed=False)["objects"]

    before, replayed = exported(), world.runtime.replay("i")
    legacy_denial(world)
    world.runtime.execute(TransitionState("i", "send"), actor=STRANGER)
    assert exported() == before
    assert world.runtime.replay("i") == replayed
    assert world.runtime.replay("i", allow_legacy=True) == replayed
