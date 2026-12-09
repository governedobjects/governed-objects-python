# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Threat-model properties P1 and P6 under malformed input: every command gets
a governed outcome, never an unhandled exception, and a refusal changes
nothing."""
from hypothesis import example, given
from hypothesis import strategies as st

from governed_objects.domain.command import (
    AddRelationship, Command, CreateObject, ReadObject, RemoveRelationship, TransitionState,
)
from governed_objects.domain.command_context import CommandContext
from governed_objects.domain.models import CommandResult, Decision
from tests.property.junk import junk
from tests.property.world import World

identity = st.sampled_from(["d", "e", "new", "missing"]) | junk
kind = st.sampled_from(["Doc", "SubDoc", "Item", "Unknown", "DelegatedMandate"]) | junk
action = st.sampled_from(["finish", "update", "explain", "create", "read", "nothing"]) | junk
name = st.sampled_from(["near", "far"]) | junk
data = st.sampled_from([{}, {"public": "x"}]) | junk | st.dictionaries(st.text(max_size=4), junk, max_size=2)
entries = st.none() | junk | st.lists(
    st.fixed_dictionaries({"relation": name, "target_id": identity}, optional={"target_type": junk,
                                                                            "source_id": identity}),
    max_size=2)

commands = st.one_of(
    st.builds(CreateObject, identity, kind, data, state=st.none() | junk,
              metadata=st.none() | junk, relationships=entries.filter(lambda v: not isinstance(v, int))),
    st.builds(ReadObject, identity, st.none() | junk.filter(lambda v: not isinstance(v, int))),
    st.builds(TransitionState, identity, action),
    st.builds(AddRelationship, identity, name, identity, target_type=st.none() | junk),
    st.builds(RemoveRelationship, identity, name, identity),
    st.builds(Command, action, st.none() | identity, st.none() | kind,
              st.sampled_from([{}, {"set": {}}]) | junk
              | st.dictionaries(st.sampled_from(["set", "data", "fields", "relation", "target_id",
                                                 "state", "metadata", "relationships"]), junk, max_size=4)),
)
context_value = st.sampled_from([None, "", "a", "m"]) | junk
contexts = st.none() | junk | st.builds(
    CommandContext,
    command_id=st.just("c") | junk, correlation_id=st.just("c") | junk,
    idempotency_key=st.none() | st.just("k") | junk, application_id=context_value,
    expected_version=st.none() | st.integers(0, 3) | junk, mandate_id=context_value,
    purpose=context_value,
)


@given(command=commands | junk, context=contexts)
@example(command=RemoveRelationship("d", "near", "e"), context=CommandContext(mandate_id=[None]))
@example(command=RemoveRelationship("d", "near", "e"), context=CommandContext(mandate_id=2**63))
@example(command=RemoveRelationship("d", "near", "e"), context=CommandContext(purpose=b""))
@example(command=RemoveRelationship("d", "near", "e"), context=CommandContext(application_id=[None]))
def test_p1_p6_every_command_gets_a_governed_outcome(command, context):
    world = World(governed=True)
    try:
        world.create("d", relationships=[{"relation": "near", "target_id": "e"}])
        world.create("e")
        world.app("a", ["doc.read", "doc.write"])
        before = world.canonical()
        result = world.runtime.execute(command, actor=world.owner, command_context=context)
        assert isinstance(result, CommandResult)
        assert result.outcome_category is not None
        result.model_dump_json()
        if result.decision != Decision.ALLOW:
            assert world.canonical() == before
        else:
            # Whatever was accepted can be read back.
            for obj in world.store.list_all():
                assert world.runtime.execute(ReadObject(obj.id), actor=world.owner).decision == "ALLOW"
                world.runtime.history(obj.id)
    finally:
        world.close()


@given(value=junk)
def test_p4_graph_reads_accept_no_malformed_start(value):
    world = World()
    try:
        world.create("d")
        assert world.runtime.traverse(world.owner, value) == [] or value == "d"
        assert world.runtime.related(world.owner, value) == [] or value == "d"
    finally:
        world.close()
