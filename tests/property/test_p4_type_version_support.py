# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Threat-model property P4: for a requester without authority, nothing about
a denial varies with whether the target's type version is supported
(AUTH-DISCLOSE-001 clause 2)."""
import json

import pytest
from hypothesis import example, given
from hypothesis import strategies as st

from governed_objects.domain.command import (
    AddRelationship, Command, CreateObject, ReadObject, RemoveRelationship, TransitionState,
)
from governed_objects.domain.command_context import CommandContext
from governed_objects.interchange.export import ExportRefused
from governed_objects.policy.context import AuthorizationContext
from tests.property.world import ALL_CAPS, World

# Capabilities that neither read a Doc nor change one.
POWERLESS = ("doc.create", "f.a", "unrelated")

MUTATIONS = {
    "add": lambda: AddRelationship("d", "near", "x"),
    "add-existing": lambda: AddRelationship("d", "near", "e"),
    "add-undeclared": lambda: AddRelationship("d", "zzz", "x"),
    "add-empty": lambda: AddRelationship("d", "", ""),
    "remove": lambda: RemoveRelationship("d", "near", "e"),
    "remove-absent": lambda: RemoveRelationship("d", "far", "x"),
    "remove-empty": lambda: RemoveRelationship("d", "", ""),
    "transition": lambda: TransitionState("d", "finish"),
    "transition-unknown": lambda: TransitionState("d", "nothing"),
    "state-change": lambda: Command("update", "d", payload={"set": {"public": "x"}}),
    "domain-action": lambda: Command("explain", "d"),
}
OTHERS = {
    "read": lambda: ReadObject("d"),
    "duplicate-create": lambda: CreateObject("d", "Doc", {}),
}
BOUNDS = ("none", "mandate", "application", "unknown-application", "unknown-mandate",
          "foreign-mandate", "expired-mandate", "wrong-purpose", "constraint")


def observe(supported, name, held, bound, expected=None, key=None):
    """Everything a requester is told, with only type-version support varied."""
    world = World()
    try:
        world.create("d", {"public": "p"}, relationships=[{"relation": "near", "target_id": "e"}])
        world.create("e")
        issuer = world.actor("issuer", ALL_CAPS)
        context = {}
        capabilities = set(held)
        constraints = ()
        if bound in ("mandate", "expired-mandate", "wrong-purpose", "foreign-mandate"):
            # A broad actor whose effective authority the bound takes away.
            capabilities = set(ALL_CAPS)
            delegate = world.actor("requester" if bound != "foreign-mandate" else "other", ALL_CAPS)
            extra = {}
            if bound == "expired-mandate":
                extra["valid_until"] = "2000-01-01T00:00:00+00:00"
            if bound == "wrong-purpose":
                extra["purposes"] = ["work"]
            granted = (ALL_CAPS if bound in ("expired-mandate", "wrong-purpose")
                       else (set(held) & ALL_CAPS) | {"mandate.read"})
            created = world.mandate("m", issuer, delegate, granted, activate=False, **extra)
            assert created.decision == "ALLOW", created.reason
            world.store.save(world.store.get("m").model_copy(update={"state": "active"}))
            context["mandate_id"] = "m"
        elif bound == "application":
            capabilities = set(ALL_CAPS)
            context["application_id"] = world.app("a", held)
        elif bound == "unknown-application":
            context["application_id"] = "nowhere"
        elif bound == "unknown-mandate":
            context["mandate_id"] = "nobody"
        elif bound == "constraint":
            capabilities = set(ALL_CAPS)
            constraints = ("must_hold",)
        requester = world.actor("requester", capabilities, constraints)
        if not supported:
            world.store.save(world.store.get("d").model_copy(update={"type_version": "older"}))
        before = world.canonical()
        command = (MUTATIONS | OTHERS)[name]()
        result = world.runtime.execute(command, actor=requester, command_context=CommandContext(
            command_id="c", correlation_id="c", expected_version=expected, idempotency_key=key, **context))
        assert result.decision != "ALLOW" and world.canonical() == before
        return json.dumps(result.model_dump(mode="json"), sort_keys=True)
    finally:
        world.close()


@given(name=st.sampled_from(sorted(MUTATIONS)), held=st.sets(st.sampled_from(POWERLESS)),
       bound=st.sampled_from(BOUNDS), expected=st.none() | st.integers(0, 3),
       key=st.none() | st.just("k"))
@example(name="add", held=set(), bound="none", expected=None, key=None)
@example(name="remove", held=set(), bound="none", expected=None, key=None)
@example(name="transition", held=set(), bound="none", expected=None, key=None)
@example(name="add-empty", held=set(), bound="none", expected=None, key=None)
@example(name="remove", held=set(), bound="unknown-application", expected=None, key=None)
def test_p4_a_mutation_denial_does_not_reveal_type_version_support(name, held, bound, expected, key):
    assert observe(True, name, held, bound, expected, key) == observe(False, name, held, bound, expected, key)


@pytest.mark.parametrize("bound", BOUNDS)
@pytest.mark.parametrize("name", ["add", "remove", "transition"])
def test_p4_each_bound_is_denied_alike_for_either_binding(name, bound):
    assert observe(True, name, set(), bound) == observe(False, name, set(), bound)


@given(name=st.sampled_from(sorted(OTHERS)), held=st.sets(st.sampled_from(("f.a", "unrelated"))),
       bound=st.sampled_from(BOUNDS))
def test_p4_other_commands_do_not_reveal_type_version_support(name, held, bound):
    assert observe(True, name, held, bound) == observe(False, name, held, bound)


@given(held=st.sets(st.sampled_from(POWERLESS)))
def test_p4_graph_reads_history_and_export_do_not_reveal_type_version_support(held):
    def surfaces(supported):
        world = World(governed=True)
        try:
            world.create("d", relationships=[{"relation": "near", "target_id": "e"}])
            world.create("e")
            requester = world.actor("requester", held)
            if not supported:
                world.store.save(world.store.get("d").model_copy(update={"type_version": "older"}))
            runtime = world.runtime
            try:
                runtime.export_interchange_bundle(["d"], actor=requester, closed=False)
                refusal = None
            except ExportRefused as exc:
                refusal = (exc.code, str(exc))
            return (refusal, runtime.query(requester), runtime.traverse(requester, "d"),
                    runtime.related(requester, "d"), runtime.materialize("d", requester),
                    runtime.materialize("d", requester, auth=AuthorizationContext(purpose="x")),
                    runtime.read_history(requester, "d"))
        finally:
            world.close()

    first, second = surfaces(True), surfaces(False)
    assert first == second and first[0] is not None
