# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Threat-model properties P1 (authority before change) and P2 (authority only
narrows)."""
from datetime import timedelta

from hypothesis import given
from hypothesis import strategies as st

from governed_objects.domain.command import (
    AddRelationship, Command, CreateObject, ReadObject, RemoveRelationship, TransitionState,
)
from governed_objects.domain.command_context import CommandContext
from governed_objects.domain.models import Decision
from governed_objects.interchange import (
    GOVERNANCE_REFERENCE_MODEL, HISTORY_COMPLETENESS, HISTORY_POSITION_MODEL, SPEC_REVISION,
)
from governed_objects.interchange.importer import (
    ImportBundle, ImportEntry, ImportEvidence, ImportObject, ImportRefused,
)
from governed_objects.policy.context import AuthorizationContext
from tests.fixtures.delegation import NOW
from tests.property.world import ALL_CAPS, DOC_CAPS, REFERENCE, World

capabilities = st.sets(st.sampled_from(DOC_CAPS))

# name -> (command factory, capability the change needs, target object)
MUTATIONS = {
    "create": (lambda: CreateObject("new", "Doc", {}), "doc.create", None),
    "update": (lambda: Command("update", "d", payload={"set": {"public": "x"}}), "doc.write", "d"),
    "finish": (lambda: TransitionState("d", "finish"), "doc.finish", "d"),
    "add": (lambda: AddRelationship("d", "far", "e"), "doc.rel", "d"),
    "remove": (lambda: RemoveRelationship("d", "near", "e"), "doc.rel", "d"),
}


def seeded(**kwargs):
    world = World(**kwargs)
    world.create("d", {"public": "p"}, relationships=[{"relation": "near", "target_id": "e"}])
    world.create("e", {"public": "p"})
    return world


@given(name=st.sampled_from(sorted(MUTATIONS)), held=capabilities, link=st.none() | capabilities,
       owner_holds=capabilities, application=st.none() | capabilities,
       scope=st.sampled_from([None, "d", "e"]), constrained=st.booleans())
def test_p1_an_accepted_change_was_within_effective_authority(
        name, held, link, owner_holds, application, scope, constrained):
    world = seeded()
    try:
        factory, needed, target = MUTATIONS[name]
        issuer = world.actor("issuer", ALL_CAPS)
        context = {}
        effective = set(held)
        in_scope = True
        if application is not None:
            context["application_id"] = world.app("a", application)
            effective &= application
        if link is not None:
            subject = world.actor("subject", ALL_CAPS)
            declared = {"object_ids": [scope]} if scope else {}
            granted = link | {"doc.read"}
            created = world.mandate("m", issuer, subject, granted, scope=declared)
            assert created.decision == "ALLOW", created.reason
            world.actor("issuer", owner_holds | {"mandate.read"})
            effective &= granted & owner_holds
            in_scope = scope is None or target == scope
            context["mandate_id"] = "m"
        subject = world.actor("subject", held, constraints=["no"] if constrained else [])
        before = world.canonical()
        result = world.runtime.execute(factory(), actor=subject, command_context=CommandContext(**context))
        changed = world.canonical() != before
        permitted = needed in effective and in_scope and not constrained
        assert changed == permitted, (result.decision, result.deny_reason, result.reason)
    finally:
        world.close()


def importable(identity="t"):
    image = {"title": "x", "status": "draft"}
    history = (ImportEntry(position=1, effect="create", type_identity="Item", type_version="1",
                           resulting_object_version="1", post_image=image,
                           baseline_relationships=(), evidence=ImportEvidence(actor="then")),)
    return ImportBundle(
        objects=(ImportObject(identity, "Item", "1", REFERENCE, image, (), "1", history),),
        closed=False, spec_revision=SPEC_REVISION, history_completeness=HISTORY_COMPLETENESS,
        history_position_model=HISTORY_POSITION_MODEL,
        governance_reference_model=GOVERNANCE_REFERENCE_MODEL)


restore_caps = st.sets(st.sampled_from(["interchange.import", "interchange.create", "interchange.read"]))


@given(held=restore_caps, application=st.none() | restore_caps, constrained=st.booleans(),
       mandated=st.none() | restore_caps)
def test_p1_p9_restoration_is_authorized_like_any_governed_operation(
        held, application, constrained, mandated):
    world = World(governed=True)
    try:
        context, effective = {}, set(held)
        if application is not None:
            context["application_id"] = world.app("a", application)
            effective &= application
        if mandated is not None:
            issuer = world.actor("issuer", ALL_CAPS)
            subject = world.actor("subject", ALL_CAPS)
            granted = mandated | {"interchange.read"}
            created = world.mandate("m", issuer, subject, granted)
            assert created.decision == "ALLOW", created.reason
            context["mandate_id"] = "m"
            effective &= granted
        subject = world.actor("subject", held, constraints=["no"] if constrained else [])
        permitted = "interchange.import" in effective and not constrained
        before = world.store.dump_tables()
        try:
            world.runtime.import_interchange_bundle(importable(), actor=subject,
                                                    command_context=CommandContext(**context))
        except ImportRefused as refusal:
            assert world.store.dump_tables() == before
            assert refusal.code == "AUTHORIZATION_DENIED", refusal
            assert not permitted
        else:
            assert permitted
    finally:
        world.close()


links = st.lists(st.tuples(capabilities, capabilities), min_size=1, max_size=3)


@given(chain=links, request=st.sampled_from(["read", "finish", "add", "query", "update"]),
       broken=st.none() | st.tuples(st.sampled_from(["revoke", "expire"]), st.integers(0, 2)))
def test_p2_a_chain_never_yields_more_than_any_link_and_ends_with_any_link(chain, request, broken):
    world = seeded()
    try:
        people = [world.actor(f"a{i}", ALL_CAPS) for i in range(len(chain) + 1)]
        until = (NOW + timedelta(days=1)).isoformat()
        declared = set(ALL_CAPS)
        for index, (granted, _) in enumerate(chain):
            declared &= granted | {"doc.read"}
            created = world.mandate(
                f"m{index}", people[index], people[index + 1], declared,
                parent=f"m{index - 1}" if index else None, valid_until=until)
            assert created.decision == "ALLOW", created.reason
        effective = set(declared) & set(ALL_CAPS)
        for index, (_, kept) in enumerate(chain):
            world.actor(f"a{index}", (ALL_CAPS - set(DOC_CAPS)) | kept)
            effective &= kept
        leaf, subject = f"m{len(chain) - 1}", people[-1]
        alive = True
        if broken is not None:
            how, index = broken
            index %= len(chain)
            alive = False
            if how == "revoke":
                world.actor(f"a{index}", ALL_CAPS)
                revoked = world.runtime.execute(TransitionState(f"m{index}", "revoke"), actor=people[index])
                assert revoked.decision == "ALLOW", revoked.reason
            else:
                values = world.store.get(f"m{index}")
                world.store.save(values.model_copy(update={"data": {
                    **values.data, "valid_until": (NOW - timedelta(seconds=1)).isoformat()}}))
        context = CommandContext(mandate_id=leaf)
        before = world.canonical()
        if request == "query":
            needed = "doc.read"
            try:
                found = world.runtime.query(subject, object_type="Doc",
                                            auth=AuthorizationContext(mandate_id=leaf))
            except ValueError:
                found = []
            allowed = bool(found)
        else:
            command, needed = {
                "read": (ReadObject("d"), "doc.read"),
                "finish": (TransitionState("d", "finish"), "doc.finish"),
                "add": (AddRelationship("d", "far", "e"), "doc.rel"),
                "update": (Command("update", "d", payload={"set": {}}), "doc.write"),
            }[request]
            allowed = world.runtime.execute(command, actor=subject,
                                            command_context=context).decision == Decision.ALLOW
        assert allowed == (alive and needed in effective)
        if not alive:
            assert world.canonical() == before
    finally:
        world.close()


@given(parent=capabilities, child=capabilities)
def test_p2_a_child_mandate_cannot_be_declared_wider_than_its_parent(parent, child):
    world = World()
    try:
        first, second, third = (world.actor(f"a{i}", ALL_CAPS) for i in range(3))
        assert world.mandate("p", first, second, parent | {"doc.read"}).decision == "ALLOW"
        result = world.mandate("c", second, third, child | {"doc.read"}, parent="p")
        assert (result.decision == "ALLOW") == (child | {"doc.read"} <= parent | {"doc.read"})
    finally:
        world.close()
