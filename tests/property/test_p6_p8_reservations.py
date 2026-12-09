# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""The per-object change reservation: fencing, the checks repeated at commit,
the evidence kept for an effect that was not committed, and what a waiting
writer is told."""
from contextlib import contextmanager
from threading import Event, Thread

import pytest

from governed_objects.adapters.context import AdapterExecuteResult
from governed_objects.domain.command import (
    AddRelationship, Command, CreateObject, ReadObject, RemoveRelationship, TransitionState,
)
from governed_objects.domain.command_context import CommandContext
from governed_objects.domain.models import Decision
from governed_objects.interchange.importer import ImportRefused
from governed_objects.limits import Limits
from governed_objects.policy.reasons import DenyReason
from tests.fixtures.interchange import STANDARD_REQUIREMENTS
from tests.property.interleave import competing
from tests.property.test_p5_p6_p9_validity import valid_bundle
from tests.property.test_p6_p8_transactions import (
    THEIRS, WRITE, actions, mandated, ok, run, shared,
)
from tests.property.world import ITEM_CAPS, World


@pytest.fixture
def world():
    world = World(governed=True)
    world.create("d", {"public": "start"})
    yield world
    world.close()


def during_effect(world, action, *, fail=None):
    """Make the adapter perform ``action`` while it is "in the backing system"."""
    execute = world.adapter.adapter_execute
    armed = [action]

    def effectful(obj, command, context):
        result = execute(obj, command, context)
        if command.action != "update" or not armed:
            return result
        armed.pop()()
        if fail is not None:
            raise fail
        return AdapterExecuteResult(success=True, object=result.object)

    world.adapter.adapter_execute = effectful


@contextmanager
def before_commit(store, action):
    """Run ``action`` just before the second transaction of a request: after the
    reservation and every earlier check, before the one that commits."""
    original = store.observation_transaction
    calls = []

    def hooked():
        if not store._observation_transaction_active:
            calls.append(None)
            if len(calls) == 2:
                action()
        return original()

    store.observation_transaction = hooked
    try:
        yield
    finally:
        store.observation_transaction = original
    assert len(calls) >= 2, "the request never reached its commit"


def expire(world, object_id="d"):
    world.store._conn.execute(
        "UPDATE change_reservations SET expires_at = 0 WHERE object_id = ? AND outcome IS NULL", (object_id,))
    world.store._conn.commit()


def evidence(world, object_id="d"):
    return [(r["action"], r["outcome"]) for r in world.runtime.uncommitted_changes(object_id)]


def revoke(world):
    return lambda: ok(run(world, TransitionState("m", "revoke")))


def delegated(world, command, delegate):
    return world.runtime.execute(command, actor=delegate, command_context=CommandContext(mandate_id="m"))


def test_p1_p2_authority_revoked_during_the_effect_refuses_the_commit(world):
    delegate = mandated(world)
    during_effect(world, revoke(world))
    result = delegated(world, WRITE, delegate)
    assert result.decision == Decision.DENY
    assert world.store.get("d").version == 1 and actions(world) == ["create"]
    assert [a for a, _ in evidence(world)] == ["update"]
    assert evidence(world)[0][1] == "effect_not_committed"


@pytest.mark.parametrize("command", [
    AddRelationship("d", "near", "x"), RemoveRelationship("d", "near", "kept"),
], ids=["add", "remove"])
def test_p1_p2_p8_authority_is_decided_again_where_a_relationship_is_written(world, command):
    ok(run(world, AddRelationship("d", "near", "kept")))
    delegate = mandated(world)
    before = actions(world)
    with before_commit(world.store, revoke(world)):
        assert delegated(world, command, delegate).decision == Decision.DENY
    assert actions(world) == before and evidence(world) == []


def test_p1_p2_p8_authority_is_decided_again_where_an_object_is_created(world):
    delegate = mandated(world)
    with competing(world.store, "observation_transaction", revoke(world)):
        result = delegated(world, CreateObject("n", "Doc", {"public": "p"}), delegate)
    assert result.decision == Decision.DENY and world.store.get("n") is None


def test_p1_p2_p9_authority_is_decided_again_where_an_import_is_written(world):
    delegate = mandated(world)
    with competing(world.store, "restore_imported", revoke(world)):
        with pytest.raises(ImportRefused):
            world.runtime.import_interchange_bundle(
                valid_bundle(), actor=delegate, command_context=CommandContext(mandate_id="m"))
    assert world.store.get("t") is None


def test_p8_a_lease_that_expired_does_not_commit(world):
    during_effect(world, lambda: expire(world))
    result = run(world, WRITE)
    assert result.decision == Decision.CONFLICT
    assert world.store.get("d").version == 1 and actions(world) == ["create"]
    assert evidence(world) == [("update", "effect_not_committed")]


def test_p7_p8_a_lease_that_was_taken_over_does_not_commit(world):
    def takeover():
        expire(world)
        # A second thread: a thread never waits for, or takes over, itself.
        thread = Thread(target=lambda: ok(run(world, THEIRS)))
        thread.start()
        thread.join(10)

    during_effect(world, takeover)
    assert run(world, WRITE).decision == Decision.CONFLICT
    assert world.store.get("d").data["public"] == "theirs"
    assert actions(world) == ["create", "update"]
    assert evidence(world) == [("update", "effect_not_committed")]


def test_p7_an_adapter_that_raises_leaves_evidence_and_releases_the_object(world):
    during_effect(world, lambda: None, fail=RuntimeError("lost connection"))
    with pytest.raises(RuntimeError):
        run(world, WRITE)
    assert evidence(world) == [("update", "effect_unknown")]
    assert actions(world) == ["create"]
    ok(run(world, THEIRS))


def test_p7_a_commit_that_fails_after_the_effect_leaves_evidence(world):
    during_effect(world, lambda: None)

    def broken(event):
        raise OSError("disk full")

    world.store.append_accepted = broken
    with pytest.raises(OSError):
        run(world, WRITE)
    del world.store.append_accepted
    assert world.store.get("d").version == 1
    assert evidence(world) == [("update", "effect_unknown")]


def test_p7_a_lease_left_by_a_crash_remains_as_evidence(world):
    leases = world.runtime._reservations
    assert leases._try("d", "owner", "update", "effect") is not None
    assert evidence(world) == []  # still running, as far as anyone knows
    expire(world)
    assert evidence(world) == [("update", "lease_expired")]
    ok(run(world, THEIRS))
    assert evidence(world) == [("update", "lease_expired")]
    assert [e.action for e in world.runtime.accepted_history("d")] == ["create", "update"]


def test_p7_a_committed_or_refused_change_leaves_no_reservation_row(world):
    ok(run(world, WRITE))
    run(world, TransitionState("d", "no_such_action"))
    assert world.store.dump_tables()["change_reservations"] == []


# --- two connections to one database file -------------------------------------

@pytest.fixture
def pair(tmp_path):
    """Two runtimes, each with its own connection, as two processes would be."""
    path = tmp_path / "shared.db"
    one, two = shared(path), shared(path)
    ok(one.runtime.execute(CreateObject("i", "Item", {"title": "t"}), actor=one.owner))
    yield one, two
    one.close()
    two.close()


def held(world, lease_seconds=60.0, wait=0.2):
    """Take the reservation on "i" as a writer that is slow in a backing system."""
    leases = world.runtime._reservations
    leases.lease_seconds, leases.wait_seconds = lease_seconds, wait
    release, taken = Event(), Event()

    def hold():
        with leases.reserve("i", "slow", "update", "effect"):
            taken.set()
            release.wait(20)

    thread = Thread(target=hold)
    thread.start()
    assert taken.wait(10)
    return release, thread


def add(world, **context):
    return world.runtime.execute(
        AddRelationship("i", "near", "x"), actor=world.owner,
        command_context=CommandContext(**context) if context else None)


def test_p8_p11_a_waiting_writer_is_told_to_retry_after_a_bounded_wait(pair):
    one, two = pair
    two.runtime._reservations.wait_seconds = 0.2
    release, thread = held(one)
    result = add(two)
    release.set()
    thread.join(10)
    assert (result.decision, result.outcome_category) == (Decision.CONFLICT, "CONFLICT")
    assert result.conflict_reason is None and "retry" in result.reason
    ok(add(two))


def test_p8_a_waiting_writer_proceeds_when_the_object_is_released(pair):
    one, two = pair
    release, thread = held(one)
    two.runtime._reservations.wait_seconds = 10
    results = []
    writer = Thread(target=lambda: results.append(add(two)))
    writer.start()
    writer.join(0.2)
    assert writer.is_alive()  # waiting, not refused
    release.set()
    writer.join(10)
    thread.join(10)
    ok(results[0])


def test_p4_a_requester_without_authority_never_learns_the_object_is_busy(pair):
    one, two = pair
    stranger = two.actor("stranger", [])
    before = two.runtime.execute(AddRelationship("i", "near", "x"), actor=stranger)
    release, thread = held(one)
    two.runtime._reservations.wait_seconds = 0.2
    during = two.runtime.execute(AddRelationship("i", "near", "x"), actor=stranger)
    release.set()
    thread.join(10)
    assert during == before
    assert during.deny_reason == DenyReason.READ_NOT_AUTHORIZED.value


def test_p4_a_writer_that_cannot_read_gets_an_ordinary_conflict(pair):
    one, two = pair
    writer = two.actor("writer", ITEM_CAPS - frozenset(STANDARD_REQUIREMENTS["read"]))
    assert two.runtime.execute(ReadObject("i"), actor=writer).decision == Decision.DENY

    def attempt(**context):
        return two.runtime.execute(
            AddRelationship("i", "near", "x"), actor=writer,
            command_context=CommandContext(**context) if context else None)

    stale = attempt(expected_version=99)
    release, thread = held(one)
    two.runtime._reservations.wait_seconds = 0.2
    busy = attempt()
    release.set()
    thread.join(10)
    assert stale.decision == Decision.CONFLICT
    visible = ("decision", "outcome_category", "reason", "conflict_reason", "deny_reason",
               "object_version", "actual_version", "data", "events")
    assert {n: getattr(busy, n) for n in visible} == {n: getattr(stale, n) for n in visible}


def test_p11_lease_and_wait_defaults_and_host_settings(world):
    assert (Limits().lease_seconds, Limits().contention_wait_seconds) == (60.0, 5.0)
    assert Limits(lease_seconds=0, contention_wait_seconds=-1) == Limits()
    assert (world.runtime._reservations.lease_seconds, world.runtime._reservations.wait_seconds) == (60.0, 5.0)
