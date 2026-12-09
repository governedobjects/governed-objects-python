# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Threat-model properties P6 (rejected means unchanged), P7 (history is
complete and honest) and P8 (stale changes lose) when requests overlap. Every
test places a competing request at one exact point inside another."""
from contextlib import contextmanager
from threading import Thread

import pytest

from governed_objects.adapters.context import AdapterExecuteResult
from governed_objects.adapters.mandate import MandateAdapter
from governed_objects.domain.command import (
    AddRelationship, Command, CreateObject, ReadObject, RemoveRelationship, TransitionState,
)
from governed_objects.domain.command_context import CommandContext
from governed_objects.domain.models import Actor, ActorType, Decision, Relationship
from governed_objects.interchange.importer import ImportRefused
from governed_objects.interchange.types import PortableTypeAdapter
from governed_objects.outbound.models import RepairStatus
from governed_objects.persistence.sqlite import SQLiteStore
from governed_objects.providers.registry import ProviderRegistry
from governed_objects.runtime.runtime import GovernedObjectRuntime
from tests.fixtures.providers import build_scenario
from tests.fixtures.reducers import SyntheticReducer
from tests.property.interleave import before_first_write, competing
from tests.property.test_p5_p6_p9_validity import valid_bundle
from tests.property.world import ALL_CAPS, World

WRITE = Command("update", "d", payload={"set": {"public": "mine"}})
THEIRS = Command("update", "d", payload={"set": {"public": "theirs"}})


@pytest.fixture
def world():
    world = World(governed=True)
    world.create("d", {"public": "start"})
    yield world
    world.close()


def run(world, command, **context):
    return world.runtime.execute(
        command, actor=world.owner,
        command_context=CommandContext(**context) if context else None)


def ok(result):
    assert result.decision == Decision.ALLOW, result.reason
    return result


def actions(world, identity="d"):
    return [e.action for e in world.runtime.accepted_history(identity)]


def edges(world, identity="d"):
    return sorted((r.relation, r.target_id, r.metadata.get("source"))
                  for r in world.store.list_for_source(identity))


@pytest.mark.parametrize("operation", ["add", "remove"])
def test_p7_p8_overlapping_relationship_changes_are_accepted_once(world, operation):
    kind = AddRelationship if operation == "add" else RemoveRelationship
    if operation == "remove":
        ok(run(world, AddRelationship("d", "near", "x")))
    before = world.store.get("d").version
    theirs = []
    with before_first_write(world.store, lambda: theirs.append(ok(run(world, kind("d", "near", "x"))))):
        mine = ok(run(world, kind("d", "near", "x")))
    assert actions(world).count(f"{operation}_relationship") == 1
    assert world.store.get("d").version == before + 1
    assert mine.events == []  # the second one is an accepted no-op
    assert mine.object_version == theirs[0].object_version == before + 1


def mandated(world):
    """A delegate holding everything the owner delegates to it."""
    delegate = world.actor("delegate", ALL_CAPS)
    ok(world.mandate("m", world.owner, delegate, ALL_CAPS))
    return delegate


@pytest.mark.parametrize("command", [
    WRITE, TransitionState("d", "finish"), AddRelationship("d", "near", "x"),
    RemoveRelationship("d", "near", "kept"), CreateObject("n", "Doc", {"public": "p"}),
], ids=["update", "finish", "add", "remove", "create"])
def test_p1_p2_p8_a_mandate_revoked_before_commit_ends_the_change(world, command):
    ok(run(world, AddRelationship("d", "near", "kept")))
    delegate = mandated(world)
    before = world.canonical()
    with before_first_write(world.store, lambda: ok(run(world, TransitionState("m", "revoke")))):
        result = world.runtime.execute(command, actor=delegate,
                                       command_context=CommandContext(mandate_id="m"))
    assert result.decision != Decision.ALLOW
    after = world.canonical()
    assert {k: v for k, v in after.items() if k != "m"} == {k: v for k, v in before.items() if k != "m"}


def test_p1_p2_p9_a_mandate_revoked_before_commit_ends_an_import(world):
    delegate = mandated(world)
    with before_first_write(world.store, lambda: ok(run(world, TransitionState("m", "revoke")))):
        with pytest.raises(ImportRefused):
            world.runtime.import_interchange_bundle(
                valid_bundle(), actor=delegate, command_context=CommandContext(mandate_id="m"))
    assert world.store.get("t") is None


class Effects:
    """Counts the external effects of the test adapter and gives it a provider
    relationship snapshot to apply."""

    def __init__(self, world):
        self.performed = []
        execute = world.adapter.adapter_execute

        def effectful(obj, command, context):
            result = execute(obj, command, context)
            if command.action != "update":
                return result
            self.performed.append(command.payload["set"]["public"])
            proposed = result.object.model_copy(update={
                "metadata": {**result.object.metadata, "provider_binding": {"provider_name": "ext"}}})
            return AdapterExecuteResult(success=True, object=proposed, relationships=[
                Relationship(source_id=obj.id, relation="far", target_id=command.payload["set"]["public"])])

        world.adapter.adapter_execute = effectful


@pytest.mark.parametrize("conditional", [False, True], ids=["unconditional", "conditional"])
def test_p6_p8_a_change_that_loses_has_no_external_effect(world, conditional):
    effects = Effects(world)
    context = {"expected_version": 1} if conditional else {}
    with before_first_write(world.store, lambda: ok(run(world, TransitionState("d", "finish")))):
        mine = run(world, WRITE, **context)
    assert mine.decision != Decision.ALLOW
    assert effects.performed == []
    assert edges(world) == []


def test_p6_an_external_effect_belongs_to_a_committed_change(world):
    effects = Effects(world)
    theirs = []
    with before_first_write(world.store, lambda: theirs.append(run(world, THEIRS))):
        mine = run(world, WRITE)
    accepted = [r for r in (mine, theirs[0]) if r.decision == Decision.ALLOW]
    assert len(effects.performed) == len(accepted) == actions(world).count("update")
    assert {target for _, target, _ in edges(world)} <= set(effects.performed)


def test_p6_p8_overlapping_retries_perform_the_effect_once(world):
    effects = Effects(world)
    theirs = []
    key = {"idempotency_key": "k"}
    with before_first_write(world.store, lambda: theirs.append(run(world, WRITE, **key))):
        mine = run(world, WRITE, **key)
    assert [mine.decision, theirs[0].decision] == [Decision.ALLOW] * 2
    assert mine.object_version == theirs[0].object_version == 2
    assert effects.performed == ["mine"]
    assert actions(world) == ["create", "update"]


READS = {
    "read": lambda w: w.runtime.execute(ReadObject("d"), actor=w.owner),
    "query": lambda w: w.runtime.query(w.owner, object_type="Doc"),
    "traverse": lambda w: w.runtime.traverse(w.owner, "d"),
    "materialize": lambda w: w.runtime.materialize("d"),
}


@pytest.mark.parametrize("path", sorted(READS))
def test_p7_p8_provider_hydration_never_writes_back_an_older_object(world, path):
    world.adapter.provider_view["d"] = {"public": "outside"}
    with competing(world.adapter, "load", lambda: ok(run(world, THEIRS))):
        READS[path](world)
    stored = world.store.get("d")
    assert (stored.version, stored.data["public"]) == (2, "theirs")


def test_p7_p8_detach_never_writes_back_an_older_object(world):
    world.adapter.provider_view["d"] = {"public": "outside"}
    with competing(world.adapter, "load", lambda: ok(run(world, THEIRS))):
        world.runtime.detach_provider("d")
    stored = world.store.get("d")
    assert (stored.version, stored.data["public"]) == (2, "theirs")


def replayable(world):
    world.runtime._extensions.register_reducer("Doc", SyntheticReducer())
    ok(run(world, AddRelationship("d", "near", "x")))
    return world


def test_p7_p8_replay_never_writes_back_an_older_object(world):
    replayable(world)
    with before_first_write(world.store, lambda: ok(run(world, THEIRS))):
        world.runtime.replay("d")
    stored = world.store.get("d")
    assert (stored.version, stored.data["public"]) == (3, "theirs")


@pytest.mark.parametrize("method", ["remove", "add"])
def test_p6_p7_a_replay_that_fails_midway_changes_nothing(world, method):
    replayable(world)
    # Make the stored snapshot differ from history, so a partial write shows.
    world.store.save(world.store.get("d").model_copy(update={"data": {"public": "drifted"}}))
    before = world.store.dump_tables()

    def broken(*args, **kwargs):
        raise RuntimeError("disk")

    setattr(world.store, method, broken)
    with pytest.raises(RuntimeError, match="disk"):
        world.runtime.replay("d")
    delattr(world.store, method)
    assert world.store.dump_tables() == before


def test_p7_p9_an_export_taken_during_a_change_is_one_revision(tmp_path):
    """The competing writer uses its own connection, as another process would."""
    path = tmp_path / "shared.db"
    world, other = shared(path), shared(path)
    try:
        ok(world.runtime.execute(CreateObject("i", "Item", {"title": "t"}), actor=world.owner))
        writer = Thread(target=lambda: ok(other.runtime.execute(
            AddRelationship("i", "near", "x"), actor=other.owner)))

        def compete():
            writer.start()
            writer.join(0.5)  # returns early unless the export holds the writer off

        with competing(world.runtime, "canonical_relationships", compete):
            bundle = world.runtime.export_interchange_bundle(["i"], actor=world.owner, closed=False)
        writer.join(10)
        exported = bundle["objects"][0]
        asserted = [e for e in exported["history"] if e["effect"] == "relationship_add"]
        assert len(exported["relationships"]) == len(asserted)
    finally:
        world.close()
        other.close()


def shared(path):
    """A world whose runtime uses its own connection to a database file."""
    world = World(governed=True)
    world.store.close()
    runtime = world.runtime
    world.store = SQLiteStore(path)
    world.runtime = GovernedObjectRuntime.configured(
        store=world.store, type_registry=world.types,
        adapters=[world.adapter, MandateAdapter(), PortableTypeAdapter(world.types)],
        extension_registry=runtime._extensions, providers=ProviderRegistry(),
        application_registry=world.apps, clock=world.clock, governance=world.governance)
    return world


# --- provider operations ------------------------------------------------------

@pytest.fixture
def cell(tmp_path):
    scenario = build_scenario(tmp_path / "cell.db")
    yield scenario
    scenario.store.close()


CELL_OWNER = Actor(id="o", type=ActorType.SERVICE, capabilities=["cell.close", "cell.read"])


def close_cell(scenario):
    return scenario.runtime.execute(TransitionState("cell", "close"), actor=CELL_OWNER)


def closing(scenario, results):
    return lambda: results.append(close_cell(scenario))


def refused_then_accepted(scenario, results):
    """The competitor was told to retry, and the retry is accepted."""
    assert [r.decision for r in results] == [Decision.CONFLICT]
    ok(close_cell(scenario))
    stored = scenario.store.get("cell")
    assert (stored.version, stored.state) == (2, "closed")
    return stored


def test_p7_p8_nothing_is_accepted_while_a_provider_is_replaced(cell):
    results = []
    with before_replacement_save(cell, closing(cell, results)):
        cell.runtime.replace_provider("cell", new_provider_name="unrelated-b", new_external_id="second")
    stored = refused_then_accepted(cell, results)
    assert stored.metadata["provider_binding"]["external_id"] == "second"


def test_p7_p8_nothing_is_accepted_while_a_repair_is_recorded(cell):
    plan = cell.runtime.plan_repair("cell")
    results = []
    with before_replacement_save(cell, closing(cell, results), after="apply_patch"):
        assert cell.runtime.apply_repair(plan).status == RepairStatus.APPLIED
    refused_then_accepted(cell, results)


@contextmanager
def before_replacement_save(scenario, action, after="create_from_canonical"):
    """Compete once the provider has been written and the runtime is about to
    record that."""
    original = getattr(scenario.provider, after)
    context = before_first_write(scenario.store, action)

    def hooked(*args, **kwargs):
        value = original(*args, **kwargs)
        context.__enter__()
        return value

    setattr(scenario.provider, after, hooked)
    try:
        yield
    finally:
        context.__exit__(None, None, None)


def test_p6_p8_the_canonical_value_cannot_be_replaced_while_it_is_written_out(cell):
    plan = cell.runtime.plan_repair("cell")
    results = []
    with competing(cell.runtime.outbound.repair_store, "append_sync_event", closing(cell, results)):
        assert cell.runtime.apply_repair(plan).status == RepairStatus.APPLIED
    refused_then_accepted(cell, results)


def test_p6_p8_a_repair_planned_before_a_change_writes_nothing(cell):
    plan = cell.runtime.plan_repair("cell")
    ok(close_cell(cell))
    assert cell.runtime.apply_repair(plan).status == RepairStatus.CANONICAL_CONFLICT
    assert cell.provider.writes == []
