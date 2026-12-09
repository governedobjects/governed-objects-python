# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Threat-model property P3: reads disclose only what the reader may read."""
import json
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from governed_objects.agent.session import GovernedAgentSession
from governed_objects.domain.command import (
    AddRelationship, Command, CreateObject, ReadObject, RemoveRelationship, TransitionState,
)
from governed_objects.domain.command_context import CommandContext
from governed_objects.domain.models import Decision
from governed_objects.interchange.export import ExportRefused
from governed_objects.interchange.governance import TypeScopedGovernance
from governed_objects.interchange.types import PortableTypeAdapter, build_type_definition
from governed_objects.llm.model import ToolCall
from governed_objects.llm.tools.surface import GovernedAgentTools
from governed_objects.observations.models import ExternalObservation, FieldChange
from governed_objects.persistence.sqlite import SQLiteStore
from governed_objects.policy.context import AuthorizationContext
from governed_objects.runtime.runtime import GovernedObjectRuntime
from governed_objects.types.registry import TypeRegistry
from governed_objects.types.schema import FieldAccessRule
from tests.fixtures.interchange import STANDARD_REQUIREMENTS
from tests.generic_bootstrap import generic_dependencies
from tests.property.world import ALL_CAPS, DOC_CAPS, FIELD_CAPS, FIELDS, World

subsets = st.sets(st.sampled_from(FIELD_CAPS))
rules = st.dictionaries(st.sampled_from(FIELDS),
                        st.lists(st.sampled_from(FIELD_CAPS), unique=True, max_size=2), max_size=3)
bounds = st.none() | subsets


def allowed(field, declarations, effective):
    """Every declaration in the type chain must be met; an empty one admits nobody."""
    return all(field not in d or (bool(d[field]) and set(d[field]) <= effective)
               for d in declarations)


def text(value):
    def plain(item):
        if hasattr(item, "model_dump"):
            return item.model_dump(mode="json")
        if hasattr(item, "__dataclass_fields__"):
            return {name: getattr(item, name) for name in item.__dataclass_fields__}
        return str(item)

    return json.dumps(value, default=plain)


@given(declared=rules, extra=rules, subtype=st.booleans(), held=subsets, mandated=bounds,
       principal=bounds, application=bounds)
def test_p3_no_read_path_returns_an_unreadable_field(
        declared, extra, subtype, held, mandated, principal, application):
    as_rules = lambda d: {name: FieldAccessRule(read=caps) for name, caps in d.items()}
    world = World(field_access=as_rules(declared), sub_access=as_rules(extra))
    try:
        run_p3(world, declared, extra, subtype, held, mandated, principal, application)
    finally:
        world.close()


def run_p3(world, declared, extra, subtype, held, mandated, principal, application):
    kind = "SubDoc" if subtype else "Doc"
    declarations = [declared, extra] if subtype else [declared]
    marks = {name: [f"MARK-{name}-created"] for name in FIELDS}
    world.create("d", {name: marks[name][0] for name in FIELDS}, kind=kind)
    world.create("n", {name: marks[name][0] for name in FIELDS}, kind=kind)
    assert world.runtime.execute(AddRelationship("n", "near", "d"), actor=world.owner).decision == "ALLOW"

    # A later accepted value, an external observation and a provider view.
    for name in FIELDS:
        marks[name] += [f"MARK-{name}-updated", f"MARK-{name}-observed", f"MARK-{name}-provider"]
    updated = {name: f"MARK-{name}-updated" for name in FIELDS}
    assert world.runtime.execute(Command("update", "d", payload={"set": updated}),
                                 actor=world.owner).decision == "ALLOW"
    for name in FIELDS:
        outcome = world.runtime.ingest_observation(ExternalObservation(
            object_id="d", provider_name="p", external_id="d", provider_event_id=name,
            changes={name: FieldChange(observed=f"MARK-{name}-observed")}))
        assert outcome.decision == "ACCEPT", outcome.reason
    world.adapter.provider_view["d"] = {name: f"MARK-{name}-provider" for name in FIELDS}

    reader = world.actor("reader", set(DOC_CAPS) | held)
    effective = set(held)
    context = {}
    if application is not None:
        context["application_id"] = world.app("app", set(DOC_CAPS) | application)
        effective &= application
    if mandated is not None:
        issuer = world.actor("issuer", ALL_CAPS)
        assert world.mandate("m", issuer, reader, set(DOC_CAPS) | mandated).decision == "ALLOW"
        effective &= mandated
        context["mandate_id"] = "m"
        if principal is not None:
            world.actor("issuer", (ALL_CAPS - set(FIELD_CAPS)) | principal)
            effective &= principal
    hidden = [name for name in FIELDS if not allowed(name, declarations, effective)]
    forbidden = [mark for name in hidden for mark in marks[name]]

    ctx = CommandContext(**context)
    auth = AuthorizationContext(**{k: v for k, v in context.items()}) if context else None
    runtime = world.runtime
    keyed = CommandContext(idempotency_key="k", **context)
    outputs = {}

    def run(label, action):
        outputs[label] = action()

    def execute(command, command_context=ctx):
        return runtime.execute(command, actor=reader, command_context=command_context)

    run("read", lambda: execute(ReadObject("d")))
    run("read-fields", lambda: execute(ReadObject("d", fields=list(FIELDS))))
    run("query", lambda: runtime.query(reader, object_type=kind, auth=auth))
    run("traverse", lambda: runtime.traverse(reader, "n", auth=auth))
    run("related", lambda: runtime.related(reader, "n", auth=auth))
    run("materialize", lambda: runtime.materialize("d", reader, auth=auth))
    run("materialize-filtered", lambda: runtime.materialize("d", reader, field_filter=True, auth=auth))
    run("invalid", lambda: execute(Command("explain", "d")))
    run("conflict", lambda: execute(Command("update", "d", payload={"set": {}}),
                                    CommandContext(expected_version=999, **context)))
    run("mutation", lambda: execute(Command("update", "d", payload={"set": {}}), keyed))
    run("replayed", lambda: execute(Command("update", "d", payload={"set": {}}), keyed))
    run("add", lambda: execute(AddRelationship("d", "near", "n")))
    run("add-again", lambda: execute(AddRelationship("d", "near", "n")))
    run("remove-absent", lambda: execute(RemoveRelationship("d", "far", "n")))
    run("duplicate-create", lambda: execute(CreateObject("d", kind, {})))
    run("finish", lambda: execute(TransitionState("d", "finish")))
    run("late", lambda: execute(TransitionState("d", "finish")))

    if mandated is not None:
        bound = GovernedAgentSession(
            runtime, actor=reader,
            application_id=context.get("application_id") or world.app("open", ALL_CAPS),
            mandate_id="m", purpose=None)
        if "application_id" not in context:
            context["application_id"] = "open"
        run("session-read", lambda: bound.read("d"))
        run("session-query", lambda: bound.query(object_type=kind))
        run("session-traverse", lambda: bound.traverse("n"))
        run("session-history", lambda: bound.history("d"))
        tools = GovernedAgentTools(bound)
        for tool, arguments in (("read_object", {"object_id": "d"}),
                                ("query_objects", {"object_type": kind}),
                                ("traverse_relationships", {"object_id": "n"}),
                                ("get_history", {"object_id": "d"}),
                                ("execute_action", {"object_id": "d", "action": "explain"})):
            run("tool-" + tool, lambda: tools.execute(ToolCall(id=tool, name=tool, arguments=arguments)))
    else:
        run("history", lambda: runtime.read_history(reader, "d", command_context=ctx))

    for label, value in outputs.items():
        rendered = text(value)
        leaked = [mark for mark in forbidden if mark in rendered]
        assert not leaked, (label, leaked)
    # The rule hides only what it should.
    visible = outputs["read"]
    if len(hidden) < len(FIELDS):
        assert visible.decision == Decision.ALLOW, visible.reason
        assert set(visible.data) == set(FIELDS) - set(hidden)


@given(declared=rules, held=subsets, application=bounds)
def test_p3_export_refuses_rather_than_redacts(declared, held, application):
    types = TypeRegistry()
    portable = {"type_identity": "Item", "type_version": "1",
                "state_fields": {name: "string" for name in FIELDS}, "actions": {}}
    types.register(build_type_definition(portable, STANDARD_REQUIREMENTS).model_copy(update={
        "field_access": {n: FieldAccessRule(read=c) for n, c in declared.items()}}))
    dependencies = generic_dependencies()
    runtime = GovernedObjectRuntime(
        SQLiteStore(Path(":memory:")), type_registry=types, adapters=[PortableTypeAdapter(types)],
        governance=TypeScopedGovernance("g", {("Item", "1"): "r"}), **dependencies)
    try:
        base = {c for caps in STANDARD_REQUIREMENTS.values() for c in caps}
        from governed_objects.applications.registry import ApplicationDefinition
        from governed_objects.domain.models import Actor, ActorType

        writer = Actor(id="w", type=ActorType.SERVICE, capabilities=sorted(base | set(FIELD_CAPS)))
        reader = Actor(id="r", type=ActorType.SERVICE, capabilities=sorted(base | held))
        data = {name: f"MARK-{name}" for name in FIELDS}
        assert runtime.execute(CreateObject("i", "Item", data), actor=writer).decision == "ALLOW"
        effective, context = set(held), None
        if application is not None:
            dependencies["application_registry"].register(ApplicationDefinition(
                "a", "a", capabilities=frozenset(base | application)))
            context = CommandContext(application_id="a")
            effective &= application
        readable = all(allowed(name, [declared], effective) for name in FIELDS)
        if readable:
            document = runtime.export_interchange_bundle(
                ["i"], actor=reader, closed=False, command_context=context)
            assert document["objects"][0]["accepted_state"] == data
        else:
            with pytest.raises(ExportRefused) as refusal:
                runtime.export_interchange_bundle(
                    ["i"], actor=reader, closed=False, command_context=context)
            assert "MARK" not in str(refusal.value)
    finally:
        runtime._store.close()


@given(parent=rules, child=rules, order=st.booleans())
def test_p3_a_subtype_never_loosens_a_field_rule(parent, child, order):
    from tests.property.world import doc_definition

    definitions = [
        doc_definition("Doc", field_access={n: FieldAccessRule(read=c) for n, c in parent.items()}),
        doc_definition("SubDoc", extends="Doc",
                       field_access={n: FieldAccessRule(read=c) for n, c in child.items()}),
    ]
    types = TypeRegistry()
    for definition in definitions if order else reversed(definitions):
        types.register(definition)
    resolved = types.get("SubDoc").field_access
    for name in set(parent) | set(child):
        for effective in (set(), {"f.a"}, {"f.b"}, {"f.a", "f.b"}):
            may = allowed(name, [{name: resolved[name].read}], effective)
            assert may == allowed(name, [parent, child], effective), (name, resolved[name].read)
