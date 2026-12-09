# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Threat-model property P4: for a requester without authority, the outcome
class and content do not vary with protected state."""
from hypothesis import given
from hypothesis import strategies as st

from governed_objects.domain.command import (
    AddRelationship, Command, CreateObject, ReadObject, RemoveRelationship, TransitionState,
)
from governed_objects.domain.command_context import CommandContext
from governed_objects.interchange.export import ExportRefused
from governed_objects.types.schema import FieldAccessRule
from tests.property.world import ALL_CAPS, World

hidden_state = st.fixed_dictionaries({
    "value": st.sampled_from(["", "one", "two"]),
    "finished": st.booleans(),
    "updates": st.integers(0, 2),
    "related": st.sets(st.sampled_from(["e", "f"])),
    "governance": st.sampled_from(["resolves", "rotated", "removed"]),
    "restored": st.booleans(),
})

REQUESTS = {
    "read": lambda: ReadObject("h"),
    "finish": lambda: TransitionState("h", "finish"),
    "unknown-action": lambda: TransitionState("h", "nothing"),
    "update": lambda: Command("update", "h", payload={"set": {"public": "x"}}),
    "explain": lambda: Command("explain", "h"),
    "add": lambda: AddRelationship("h", "near", "e"),
    "add-undeclared": lambda: AddRelationship("h", "zzz", "e"),
    "remove": lambda: RemoveRelationship("h", "near", "e"),
    "duplicate-create": lambda: CreateObject("h", "Doc", {}),
}


def build(state):
    world = World(governed=True, field_access={"secret": FieldAccessRule(read=["f.a"])})
    world.create("h", {"secret": state["value"], "public": state["value"]})
    world.create("e")
    world.create("f")
    run = lambda command: world.runtime.execute(command, actor=world.owner)
    for target in sorted(state["related"]):
        assert run(AddRelationship("h", "near", target)).decision == "ALLOW"
    for index in range(state["updates"]):
        assert run(Command("update", "h", payload={"set": {"other": str(index)}})).decision == "ALLOW"
    if state["finished"]:
        assert run(TransitionState("h", "finish")).decision == "ALLOW"
    if state["restored"]:
        world.mark_restored("h")
    if state["governance"] != "resolves":
        # The host's governance configuration changes under the stored object.
        world.governance._references = (
            {} if state["governance"] == "removed" else {("Doc", "1"): "another/2"})
    return world


def observe(state, name, expected, mandated):
    world = build(state)
    try:
        stranger = world.actor("stranger", ["unrelated"])
        context = {}
        if mandated:
            issuer = world.actor("issuer", ALL_CAPS)
            assert world.mandate("m", issuer, stranger, {"mandate.read"}).decision == "ALLOW"
            context["mandate_id"] = "m"
        before = world.canonical()
        result = world.runtime.execute(
            REQUESTS[name](), actor=stranger,
            command_context=CommandContext(command_id="c", correlation_id="c",
                                           expected_version=expected, **context))
        assert result.decision != "ALLOW" and world.canonical() == before
        content = result.model_dump(mode="json")
        content["events"] = [{k: v for k, v in event.items() if k not in ("event_id", "timestamp")}
                             for event in content["events"]]
        try:
            world.runtime.export_interchange_bundle(["h"], actor=stranger, closed=False)
            refusal = None
        except ExportRefused as exc:
            refusal = str(exc)
        assert refusal is not None
        listed = [o.id for o in world.runtime.query(stranger)]
        walked = world.runtime.traverse(stranger, "h")
        return content, refusal, listed, walked
    finally:
        world.close()


@given(first=hidden_state, second=hidden_state, name=st.sampled_from(sorted(REQUESTS)),
       expected=st.none() | st.integers(1, 6), mandated=st.booleans())
def test_p4_rejections_do_not_depend_on_hidden_state(first, second, name, expected, mandated):
    assert observe(first, name, expected, mandated) == observe(second, name, expected, mandated)


@given(name=st.sampled_from(["read", "finish", "add", "remove"]), supported=st.booleans())
def test_p4_the_outcome_class_does_not_reveal_type_version_support(name, supported):
    world = World()
    try:
        world.create("h")
        if not supported:
            world.store.save(world.store.get("h").model_copy(update={"type_version": "older"}))
        stranger = world.actor("stranger", ["unrelated"])
        result = world.runtime.execute(REQUESTS[name](), actor=stranger)
        assert result.outcome_category == "AUTHORIZATION_DENIED", result
        assert result.validation_checks == [] and result.data == {} and result.events == []
    finally:
        world.close()
