# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""P3/P4: what a requester receives does not depend on what it may not read.

Two worlds are built by the same governed operations and differ only in a
protected field's value, or in whether that optional field is set at all, and
in the protected lifecycle state. Every read
surface must answer a requester who sees neither identically in both."""
from __future__ import annotations

import dataclasses
import json
import re

from hypothesis import example, given
from hypothesis import strategies as st

from governed_objects.agent.session import GovernedAgentSession
from governed_objects.domain.command import AddRelationship, Command, ReadObject
from governed_objects.domain.models import Decision
from governed_objects.interchange.export import ExportRefused
from governed_objects.interchange.types import build_type_definition
from governed_objects.llm.model import ToolCall
from governed_objects.llm.tools.surface import GovernedAgentTools
from governed_objects.types.schema import FieldAccessRule, ObjectTypeDefinition
from tests.fixtures.interchange import STANDARD_REQUIREMENTS
from tests.property.world import ALL_CAPS, ITEM, World

STATES = ("alpha", "beta")
HIDE = {"read": ["f.a"]}


def _doc_type(initial, target):
    return ObjectTypeDefinition(
        kind="Doc", type_version="1", initial_state=initial,
        fields={"public": {"type": "string"}, "secret": {"type": "string"}},
        states={s: {"transitions": {"go": target, "update": s}} for s in STATES},
        actions={name: {"requires": [cap]} for name, cap in (
            ("create", "doc.create"), ("go", "doc.finish"), ("update", "doc.write"),
            ("add_relationship", "doc.rel"))},
        read_requires=["doc.read"], field_access={"secret": HIDE, "state": HIDE},
        extra={"relationship_types": ["near", "far"]})


def _item_type(initial, target):
    portable = {
        **ITEM, "state_fields": {"title": "string", "note": "string", "status": "lifecycle"},
        "lifecycle": {"field": "status", "states": list(STATES), "initial": initial,
                      "transitions": [[a, b] for a in STATES for b in STATES]},
        "actions": {"go": {"kind": "lifecycle", "from": [initial], "to": target}},
    }
    return build_type_definition(portable, STANDARD_REQUIREMENTS).model_copy(
        update={"field_access": {n: FieldAccessRule(**HIDE) for n in ("title", "status")}})


def _build(secret, initial, target):
    world = World(governed=True)
    world.types.register(_doc_type(initial, target))
    world.types.register(_item_type(initial, target))

    def done(command):
        result = world.runtime.execute(command, actor=world.owner)
        assert result.decision == Decision.ALLOW, result.reason

    world.create("peer", {"public": "peer"})
    # None leaves the optional protected field unset; "e" then holds nothing.
    held = {} if secret is None else {"secret": secret}
    world.create("d", {"public": "p", **held})
    world.create("e", dict(held))
    # A portable type requires every field, so only its value can differ.
    world.create("i", {"title": secret or "unset", "note": "n"}, kind="Item")
    done(AddRelationship("peer", "near", "d"))
    done(AddRelationship("peer", "near", "i"))
    changed = {} if secret is None else {"secret": secret + "-2"}
    done(Command("update", "d", payload={"set": changed}))
    done(Command("go", "d"))
    done(Command("go", "i"))
    seen = {} if secret is None else {"secret": secret + "-seen"}
    world.adapter.provider_view["d"] = {"public": "p", **seen}
    return world


def _plain(value):
    if hasattr(value, "model_dump"):
        value = value.model_dump(mode="json")
    elif dataclasses.is_dataclass(value):
        value = {f.name: getattr(value, f.name) for f in dataclasses.fields(value)}
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    return value


def _stable(value):
    """Without identifiers and times, which differ between any two runs."""
    text = json.dumps(_plain(value), sort_keys=True, default=str)
    text = re.sub(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "ID", text)
    return re.sub(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(\.\d+)?(Z|\+00:00)?", "TIME", text)


def _surfaces(world):
    runtime = world.runtime
    reader = world.actor("reader", ALL_CAPS - {"f.a"})
    world.app("app", ALL_CAPS)
    world.mandate("m", world.owner, reader, reader.capabilities, purposes=["p"])
    session = GovernedAgentSession(runtime, actor=reader, application_id="app",
                                   mandate_id="m", purpose="p")
    tools = GovernedAgentTools(session)

    def tool(name, **arguments):
        return tools.execute(ToolCall(id="1", name=name, arguments=arguments))

    out = {}
    types = (None, "Doc", "Item")
    for state in (None, "", *STATES, "absent"):
        for kind in types:
            for subtypes in (False, True):
                key = f"query {kind} {state!r} {subtypes}"
                out[key] = runtime.query(reader, object_type=kind, state=state, include_subtypes=subtypes)
                out["session " + key] = session.query(object_type=kind, state=state, include_subtypes=subtypes)
                arguments = {k: v for k, v in (("object_type", kind), ("state", state)) if v is not None}
                out["tool " + key] = tool("query_objects", include_subtypes=subtypes, **arguments)
        out[f"query types {state!r}"] = runtime.query(reader, object_types=["Doc", "Item"], state=state)
    out["related"] = runtime._query.related(reader, "peer")
    for start in ("peer", "d", "i"):
        out[f"traverse {start}"] = list(runtime.traverse(reader, start))
        out[f"session traverse {start}"] = list(session.traverse(start))
        out[f"tool traverse {start}"] = tool("traverse_relationships", object_id=start)
    for identity in ("d", "e", "i"):
        out[f"read {identity}"] = runtime.execute(ReadObject(identity), actor=reader)
        for fields in (["public"], ["secret"], ["title"], ["state"]):
            out[f"read {identity} {fields}"] = runtime.execute(
                ReadObject(identity, fields=fields), actor=reader)
        out[f"session read {identity}"] = session.read(identity)
        out[f"tool read {identity}"] = tool("read_object", object_id=identity)
        out[f"history {identity}"] = runtime.read_history(reader, identity)
        out[f"session history {identity}"] = session.history(identity)
        out[f"tool history {identity}"] = tool("get_history", object_id=identity)
        out[f"materialize {identity}"] = runtime.materialize(identity, reader)
        for closed in (False, True):
            try:
                out[f"export {identity} {closed}"] = runtime.export_interchange_bundle(
                    [identity], actor=reader, closed=closed)
            except ExportRefused as refused:
                out[f"export {identity} {closed}"] = (refused.code, refused.message, refused.identity)
    return {name: _stable(value) for name, value in out.items()}


hidden = st.tuples(st.sampled_from([None, "hush", "other-words", "7"]),
                   st.sampled_from(STATES), st.sampled_from(STATES))


@given(first=hidden, second=hidden)
@example(first=("hush", "alpha", "alpha"), second=("other-words", "beta", "beta"))
@example(first=(None, "alpha", "alpha"), second=("hush", "alpha", "alpha"))
def test_p3_p4_no_read_surface_varies_with_what_the_reader_cannot_see(first, second):
    one, two = _surfaces(_build(*first)), _surfaces(_build(*second))
    # The comparison is not of empty answers.
    for name in ("read d", "history d", "history i", "materialize i", "query Doc None False",
                 "traverse peer", "tool history d"):
        assert '"d"' in one[name] or '"i"' in one[name], (name, one[name])
    differing = [name for name in one if one[name] != two[name]]
    assert not differing, (len(differing), differing, one[differing[0]], two[differing[0]])
