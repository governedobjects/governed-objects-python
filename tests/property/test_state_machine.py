# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Sequences of requests by several actors (P6, P7, P8, P9), and the same
requests made at once by threads on one store and by two connections."""
import json
from threading import Barrier, Thread

from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, rule

from governed_objects.domain.command import (
    AddRelationship, Command, CreateObject, ReadObject, RemoveRelationship, TransitionState,
)
from governed_objects.domain.command_context import CommandContext
from governed_objects.domain.models import Decision
from governed_objects.interchange.artifact import decode_artifact
from tests.fixtures.interchange import STANDARD_REQUIREMENTS
from tests.fixtures.reducers import SyntheticReducer
from tests.property.test_p6_p8_transactions import ok, shared
from tests.property.world import ITEM_CAPS, World

IDS = st.sampled_from(["x", "y"])
TARGETS = st.sampled_from(["t1", "t2"])
TITLES = st.sampled_from(["a", "b"])
ACTORS = st.sampled_from(["owner", "writer", "reader", "stranger"])
EXPECTED = st.sampled_from([None, "current", "stale"])
READ = frozenset(STANDARD_REQUIREMENTS["read"])
CAPABILITIES = {"writer": ITEM_CAPS, "reader": READ, "stranger": ()}


def canonical(world):
    tables = world.store.dump_tables()
    return {
        "objects": [{k: v for k, v in row.items() if k != "metadata_json"} for row in tables["objects"]],
        "relationships": tables["relationships"],
        "accepted": [row for row in tables["events"] if row["history_position"] is not None],
    }


def check_history(world, identity):
    """Positions have no gaps or repeats, versions only increase, and the
    stored object and relationships are what history says."""
    stored = world.store.get(identity)
    history = world.runtime.accepted_history(identity)
    assert [e.history_position for e in history] == list(range(1, len(history) + 1))
    versions = [e.object_version for e in history]
    assert versions == sorted(set(versions)) and versions[-1] == stored.version
    edges = set()
    for event in history:
        key = (event.details.get("relation"), event.details.get("target_id"))
        if event.action == "add_relationship":
            assert key not in edges, "added while present"
            edges.add(key)
        elif event.action == "remove_relationship":
            assert key in edges, "removed while absent"
            edges.remove(key)
    assert edges == {(r.relation, r.target_id) for r in world.runtime.canonical_relationships(identity)}


class Requests(RuleBasedStateMachine):
    def __init__(self):
        super().__init__()
        self.world = World(governed=True)
        self.world.runtime._extensions.register_reducer("Item", SyntheticReducer())
        self.actors = {"owner": self.world.owner}
        for name, capabilities in CAPABILITIES.items():
            self.actors[name] = self.world.actor(name, capabilities)
        self.imports = 0

    def teardown(self):
        self.world.close()

    def send(self, command, actor, expected=None):
        before = canonical(self.world)
        context = None
        stored = self.world.store.get(command.object_id)
        if expected is not None and stored is not None:
            version = stored.version if expected == "current" else stored.version + 7
            context = CommandContext(expected_version=version)
        result = self.world.runtime.execute(command, actor=self.actors[actor], command_context=context)
        if result.decision != Decision.ALLOW or not result.events or isinstance(command, ReadObject):
            assert canonical(self.world) == before, "a step that was not accepted changed something"
        if expected == "stale" and stored is not None and not isinstance(command, CreateObject):
            assert result.decision != Decision.ALLOW

    @rule(identity=IDS, actor=ACTORS)
    def create(self, identity, actor):
        self.send(CreateObject(identity, "Item", {"title": "t"}), actor)

    @rule(identity=IDS, actor=ACTORS, title=TITLES, expected=EXPECTED)
    def update(self, identity, actor, title, expected):
        self.send(Command("edit", identity, payload={"set": {"title": title}}), actor, expected)

    @rule(identity=IDS, actor=ACTORS, action=st.sampled_from(["send", "close"]), expected=EXPECTED)
    def transition(self, identity, actor, action, expected):
        self.send(TransitionState(identity, action), actor, expected)

    @rule(identity=IDS, actor=ACTORS, other=TARGETS, expected=EXPECTED)
    def add(self, identity, actor, other, expected):
        self.send(AddRelationship(identity, "near", other), actor, expected)

    @rule(identity=IDS, actor=ACTORS, other=TARGETS, expected=EXPECTED)
    def remove(self, identity, actor, other, expected):
        self.send(RemoveRelationship(identity, "near", other), actor, expected)

    @rule(identity=IDS, actor=ACTORS)
    def read(self, identity, actor):
        self.send(ReadObject(identity), actor)

    @rule(identity=IDS)
    def detach_and_replay(self, identity):
        before = canonical(self.world)
        self.world.runtime.detach_provider(identity)
        if self.world.store.get(identity) is not None:
            self.world.runtime.replay(identity)
        assert canonical(self.world) == before

    @rule(identity=IDS)
    def export_and_import(self, identity):
        if self.world.store.get(identity) is None:
            return
        before = canonical(self.world)
        bundle = self.world.runtime.export_interchange_bundle([identity], actor=self.world.owner, closed=False)
        assert canonical(self.world) == before
        other = World(governed=True)
        try:
            other.runtime.import_interchange_bundle(
                decode_artifact(json.dumps(bundle)), actor=other.owner)
            again = other.runtime.export_interchange_bundle([identity], actor=other.owner, closed=False)
            assert again["objects"] == bundle["objects"]
            check_history(other, identity)
        finally:
            other.close()

    @invariant()
    def history_explains_the_store(self):
        for identity in ("x", "y"):
            if self.world.store.get(identity) is not None:
                check_history(self.world, identity)
        assert self.world.store.dump_tables()["change_reservations"] == []


TestRequests = Requests.TestCase


# --- the same requests at once -------------------------------------------------

def race(worlds, rounds=6):
    """Each world sends its own mix of changes to one object, in step."""
    first = worlds[0]
    ok(first.runtime.execute(CreateObject("x", "Item", {"title": "t"}), actor=first.owner))
    barrier = Barrier(4)
    outcomes, errors = [], []

    def worker(number):
        world = worlds[number % len(worlds)]
        try:
            for step in range(rounds):
                command = [
                    AddRelationship("x", "near", f"t{step}"),
                    RemoveRelationship("x", "near", f"t{step - 1}"),
                    Command("edit", "x", payload={"set": {"title": f"{number}-{step}"}}),
                ][(number + step) % 3]
                barrier.wait(30)
                outcomes.append(world.runtime.execute(command, actor=world.owner).decision)
        except BaseException as exc:  # reported by the test thread
            errors.append(exc)
            barrier.abort()

    threads = [Thread(target=worker, args=(n,)) for n in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert errors == []
    # Unconditional requests wait their turn: none is refused for overlapping.
    assert outcomes == [Decision.ALLOW] * (4 * rounds)
    check_history(first, "x")
    assert first.store.dump_tables()["change_reservations"] == []


def test_p7_p8_threads_on_one_store():
    world = World(governed=True)
    try:
        race([world])
    finally:
        world.close()


def test_p7_p8_two_connections_to_one_database_file(tmp_path):
    worlds = [shared(tmp_path / "race.db"), shared(tmp_path / "race.db")]
    try:
        race(worlds)
    finally:
        for world in worlds:
            world.close()


def test_p8_only_one_of_several_conditional_writers_wins(tmp_path):
    worlds = [shared(tmp_path / "race.db"), shared(tmp_path / "race.db")]
    try:
        ok(worlds[0].runtime.execute(CreateObject("x", "Item", {"title": "t"}), actor=worlds[0].owner))
        barrier, outcomes = Barrier(4), []

        def worker(number):
            world = worlds[number % 2]
            barrier.wait(30)
            outcomes.append(world.runtime.execute(
                AddRelationship("x", "near", f"t{number}"), actor=world.owner,
                command_context=CommandContext(expected_version=1)).decision)

        threads = [Thread(target=worker, args=(n,)) for n in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        assert sorted(outcomes) == [Decision.ALLOW] + [Decision.CONFLICT] * 3
        check_history(worlds[0], "x")
    finally:
        for world in worlds:
            world.close()
