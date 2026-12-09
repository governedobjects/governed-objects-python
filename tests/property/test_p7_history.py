# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Threat-model property P7: history is complete and honest. Replay reproduces
the accepted state or refuses."""
import json

import pytest
from hypothesis import given
from hypothesis import strategies as st

from governed_objects.domain.command import (
    AddRelationship, Command, RemoveRelationship, TransitionState,
)
from governed_objects.domain.models import Decision
from governed_objects.events.replay import ReplayRefused
from tests.fixtures.reducers import SyntheticReducer
from tests.property.world import World

edges = st.tuples(st.sampled_from(["near", "far", "undeclared"]), st.sampled_from(["e", "f"]))
requests = st.lists(st.one_of(
    st.sampled_from(["a", "b"]).map(lambda v: Command("update", "d", payload={"set": {"public": v}})),
    edges.map(lambda e: AddRelationship("d", *e)),
    edges.map(lambda e: RemoveRelationship("d", *e)),
    st.just(TransitionState("d", "finish")),
    st.just(TransitionState("d", "nothing")),
), max_size=8)


def triples(relationships):
    return sorted((r.source_id, r.relation, r.target_id) for r in relationships)


@given(requests=requests, tamper=st.booleans())
def test_p7_replay_reproduces_accepted_history_or_refuses(requests, tamper):
    world = World()
    try:
        runtime = world.runtime
        runtime._extensions.register_reducer("Doc", SyntheticReducer())
        world.create("d", {"public": "start"})
        accepted = 1
        for command in requests:
            result = runtime.execute(command, actor=world.owner)
            # An accepted request that changed something added exactly one event.
            accepted += result.decision == Decision.ALLOW and bool(result.events)
        history = runtime.accepted_history("d")
        assert [e.history_position for e in history] == list(range(1, accepted + 1))
        stored = world.store.get("d")
        edges_now = triples(runtime.canonical_relationships("d"))
        added = [e for e in history if e.action == "add_relationship"]
        if tamper and added:
            row = added[0]
            world.store._conn.execute(
                "UPDATE events SET details_json = ? WHERE event_id = ?",
                (json.dumps({**row.details, "source_id": "e"}), row.event_id))
            world.store._conn.commit()
            with pytest.raises(ReplayRefused):
                runtime._replayer.reconstruct_relationships("d")
            with pytest.raises(ReplayRefused):
                runtime.replay("d")
            assert world.store.get("d") == stored
            assert triples(runtime.canonical_relationships("d")) == edges_now
            return
        replayed = runtime.replay("d")
        assert (replayed.state, replayed.data, replayed.version) == (stored.state, stored.data, stored.version)
        assert triples(runtime.canonical_relationships("d")) == edges_now
    finally:
        world.close()
