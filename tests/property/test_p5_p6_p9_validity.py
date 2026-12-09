# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Threat-model properties P5 (only valid objects exist), P6 (rejected means
unchanged) and P9 (restoration is checked and refuses whole)."""
from dataclasses import fields, replace

from hypothesis import given
from hypothesis import strategies as st

from governed_objects.domain.command import (
    AddRelationship, Command, CreateObject, RemoveRelationship, TransitionState,
)
from governed_objects.domain.command_context import CommandContext
from governed_objects.domain.models import Decision
from governed_objects.interchange import (
    GOVERNANCE_REFERENCE_MODEL, HISTORY_COMPLETENESS, HISTORY_POSITION_MODEL, SPEC_REVISION,
)
from governed_objects.interchange.importer import (
    ImportBundle, ImportEntry, ImportEvidence, ImportObject, ImportRefused, ImportRelationship,
)
from governed_objects.relationships.canonical import list_canonical_for_object
from tests.property.world import ITEM, REFERENCE, World
from tests.property.junk import junk

STATES = ITEM["lifecycle"]["states"]
TRANSITIONS = [tuple(t) for t in ITEM["lifecycle"]["transitions"]]


def valid_bundle(identity="t", effects=("add", "edit", "send", "remove")):
    near = ImportRelationship(identity, "near", "x")
    other = ImportRelationship(identity, "near", "y")
    state = {"title": "t", "status": "draft"}
    relationships = [other]
    entries = [dict(effect="create", post_image=dict(state), baseline_relationships=(other,))]
    for effect in effects:
        if effect == "add":
            relationships.append(near)
            entries.append(dict(effect="relationship_add", relationship=near))
        elif effect == "remove":
            relationships.remove(near)
            entries.append(dict(effect="relationship_remove", relationship=near))
        else:
            kind = "state_change" if effect == "edit" else "lifecycle_transition"
            state = {**state, **({"title": "u"} if effect == "edit" else {"status": "sent"})}
            entries.append(dict(effect=kind, post_image=dict(state)))
    history = tuple(ImportEntry(position=i, type_identity="Item", type_version="1",
                                resulting_object_version=str(i), evidence=ImportEvidence(actor="then"), **e)
                    for i, e in enumerate(entries, 1))
    return ImportBundle(
        objects=(ImportObject(identity, "Item", "1", REFERENCE, state, tuple(relationships),
                              str(len(history)), history),),
        closed=False, spec_revision=SPEC_REVISION, history_completeness=HISTORY_COMPLETENESS,
        history_position_model=HISTORY_POSITION_MODEL,
        governance_reference_model=GOVERNANCE_REFERENCE_MODEL)


hostile = st.one_of(
    junk,
    st.sampled_from(["t", "other", "Item", "Doc", "1", "2", "cites", "near", "closed", "undeclared",
                     "create", "state_change", "lifecycle_transition", "relationship_add",
                     "relationship_remove"]),
    st.builds(ImportRelationship, st.sampled_from(["t", "other", ""]),
              st.sampled_from(["near", "cites", ""]), st.sampled_from(["x", "y", ""])),
    st.fixed_dictionaries({}, optional={"title": st.sampled_from(["t", "u"]) | junk,
                                        "status": st.sampled_from(STATES + ["undeclared"]) | junk,
                                        "extra": junk}),
)


@st.composite
def mutated_bundles(draw):
    bundle = valid_bundle()
    for _ in range(draw(st.integers(0, 3))):
        level = draw(st.sampled_from(["bundle", "object", "entry", "entry", "entry"]))
        obj = bundle.objects[0] if isinstance(bundle.objects, tuple) and bundle.objects else None
        if level == "bundle" or not isinstance(obj, ImportObject):
            name = draw(st.sampled_from([f.name for f in fields(ImportBundle)]))
            bundle = replace(bundle, **{name: draw(hostile | st.tuples(hostile))})
            continue
        history = obj.history if isinstance(obj.history, tuple) else ()
        if level == "entry" and history and all(isinstance(e, ImportEntry) for e in history):
            index = draw(st.integers(0, len(history) - 1))
            name = draw(st.sampled_from([f.name for f in fields(ImportEntry)]))
            value = draw(hostile | st.tuples(hostile))
            changed = history[:index] + (replace(history[index], **{name: value}),) + history[index + 1:]
            obj = replace(obj, history=changed)
        else:
            name = draw(st.sampled_from([f.name for f in fields(ImportObject)]))
            obj = replace(obj, **{name: draw(hostile | st.tuples(hostile))})
        bundle = replace(bundle, objects=(obj,))
    return bundle


def assert_valid_item(world, identity):
    stored = world.store.get(identity)
    assert stored.state in STATES
    assert set(stored.data) == {"title"} and isinstance(stored.data["title"], str)
    for rel in world.store.list_for_source(identity):
        assert rel.source_id == identity and rel.relation == "near" and rel.target_id
    history = world.store.list_accepted_for_object(identity)
    assert history[0].action == "create" and history[0].new_state == "draft"
    state = "draft"
    for event in history[1:]:
        assert event.new_state == state or (state, event.new_state) in TRANSITIONS
        image = event.details.get("accepted_post_image")
        if image is not None:
            assert set(image["data"]) == {"title"} and image["state"] == event.new_state
        state = event.new_state
    assert state == stored.state


@given(bundle=mutated_bundles())
def test_p5_p9_an_import_is_valid_for_its_type_or_refused_whole(bundle):
    world = World(governed=True)
    try:
        world.create("kept", relationships=[{"relation": "near", "target_id": "x"}])
        before_tables = world.store.dump_tables()
        before = world.canonical()
        try:
            world.runtime.import_interchange_bundle(bundle, actor=world.owner)
        except ImportRefused:
            assert world.store.dump_tables() == before_tables
            return
        after = world.canonical()
        assert {k: after[k] for k in before} == before, "an import changed another object"
        for identity in set(after) - set(before):
            assert isinstance(identity, str) and identity
            assert_valid_item(world, identity)
    finally:
        world.close()


@given(effects=st.sampled_from([(), ("add",), ("edit", "send"), ("add", "edit", "send", "remove")]))
def test_p9_a_valid_history_is_restored(effects):
    world = World(governed=True)
    try:
        world.runtime.import_interchange_bundle(valid_bundle(effects=effects), actor=world.owner)
        assert_valid_item(world, "t")
    finally:
        world.close()


relationship_lists = st.lists(st.fixed_dictionaries(
    {"relation": st.sampled_from(["near", "far", "cites", ""]), "target_id": st.sampled_from(["d", "e", ""])},
    optional={"source_id": st.sampled_from(["new", "d"])}), max_size=3)


@given(state=st.none() | st.sampled_from(["open", "done", "invented"]), relationships=relationship_lists)
def test_p5_a_created_object_is_in_its_initial_state_and_owns_its_relationships(state, relationships):
    world = World()
    try:
        world.create("d")
        before = world.canonical()
        result = world.runtime.execute(
            CreateObject("new", "Doc", {}, state=state, relationships=relationships), actor=world.owner)
        if result.decision != Decision.ALLOW:
            assert world.canonical() == before
            return
        assert world.store.get("new").state == "open"
        for rel in list_canonical_for_object(world.store, "new"):
            assert rel.source_id == "new" and rel.relation in ("near", "far") and rel.target_id
        assert world.canonical()["d"] == before["d"]
    finally:
        world.close()


LIES = {
    "other-id": lambda o: o.model_copy(update={"id": "e"}),
    "new-id": lambda o: o.model_copy(update={"id": "invented"}),
    "type": lambda o: o.model_copy(update={"type": "SubDoc"}),
    "type-version": lambda o: o.model_copy(update={"type_version": "9"}),
    "governance": lambda o: o.model_copy(update={"governance_reference": "forged"}),
    "in-place": lambda o: (setattr(o, "id", "e"), o)[1],
    "not-an-object": lambda o: {"id": o.id},
}


@given(lie=st.sampled_from(sorted(LIES)))
def test_p5_p6_an_adapter_cannot_substitute_another_object(lie):
    world = World(governed=True)
    try:
        world.create("d", {"public": "a"})
        world.create("e", {"public": "b"})
        world.adapter.lie = LIES[lie]
        before = world.canonical()
        result = world.runtime.execute(Command("lie", "d"), actor=world.owner)
        assert result.decision != Decision.ALLOW and result.deny_reason == "ADAPTER_RESULT_INVALID"
        assert world.canonical() == before
    finally:
        world.close()


COMMANDS = st.one_of(
    st.sampled_from([
        TransitionState("d", "finish"), TransitionState("d", "nothing"), Command("explain", "d"),
        Command("update", "d", payload={"set": {"public": "z"}}), AddRelationship("d", "cites", "e"),
        AddRelationship("d", "near", "e"), RemoveRelationship("d", "near", "e"),
        RemoveRelationship("d", "far", "e"), CreateObject("d", "Doc", {}),
        CreateObject("new", "Doc", {"public": 3}), CreateObject("new", "Doc", {}, state="done"),
        Command("lie", "d"),
    ]),
)


@given(command=COMMANDS, held=st.sets(st.sampled_from(["doc.read", "doc.write", "doc.rel",
                                                         "doc.finish", "doc.create"])),
       expected=st.none() | st.integers(0, 4), finished=st.booleans(),
       lie=st.sampled_from(sorted(LIES)))
def test_p6_a_request_that_is_not_accepted_changes_nothing(command, held, expected, finished, lie):
    world = World()
    try:
        world.create("d", relationships=[{"relation": "near", "target_id": "e"}])
        world.create("e")
        if finished:
            world.runtime.execute(TransitionState("d", "finish"), actor=world.owner)
        world.adapter.lie = LIES[lie]
        requester = world.actor("requester", held)
        before = world.canonical()
        result = world.runtime.execute(command, actor=requester,
                                       command_context=CommandContext(expected_version=expected))
        if result.decision != Decision.ALLOW:
            assert world.canonical() == before
    finally:
        world.close()
