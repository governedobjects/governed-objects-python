# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""A type with no registered adapter: every path runs with no domain rules.

Create already did this. Reads, transitions and history must do the same,
while authorization, lifecycle, read rules and history stay enforced.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from governed_objects.adapters.base import TypeAdapter
from governed_objects.applications.registry import ApplicationRegistry
from governed_objects.domain.command import CreateObject, ReadObject, TransitionState
from governed_objects.domain.models import Actor, ActorType, Decision, GovernedObject
from governed_objects.observations.models import ExternalObservation, FieldChange
from governed_objects.persistence.sqlite import SQLiteStore
from governed_objects.providers.registry import ProviderRegistry
from governed_objects.runtime.runtime import GovernedObjectRuntime
from governed_objects.types.extensions import TypeExtensionRegistry
from governed_objects.types.registry import TypeRegistry
from governed_objects.types.schema import FieldSchema, ObjectTypeDefinition

KIND = "example.widget"


def widget_types() -> TypeRegistry:
    types = TypeRegistry()
    types.register(ObjectTypeDefinition(
        kind=KIND, initial_state="active",
        states={"active": {"transitions": {"archive": "archived"}}, "archived": {}},
        fields={
            "label": FieldSchema(type="string", required=True),
            "secret": FieldSchema(type="string"),
        },
        field_access={"secret": {"read": ["widget.secret"]}},
        actions={"create": {"requires": ["widget.create"]}, "archive": {"requires": ["widget.archive"]}},
        read_requires=["widget.read"],
    ))
    return types


WRITER = Actor(id="writer", type=ActorType.SERVICE,
               capabilities=["widget.create", "widget.read", "widget.archive"])
READER = Actor(id="reader", type=ActorType.SERVICE, capabilities=["widget.read"])
STRANGER = Actor(id="stranger", type=ActorType.SERVICE)


@pytest.fixture
def runtime():
    store = SQLiteStore(Path(":memory:"))
    runtime = GovernedObjectRuntime.configured(
        store=store, type_registry=widget_types(), adapters=[],
        extension_registry=TypeExtensionRegistry(), providers=ProviderRegistry(),
        application_registry=ApplicationRegistry(),
    )
    created = runtime.execute(
        CreateObject("w-1", KIND, {"label": "first", "secret": "hidden"}), actor=WRITER)
    assert created.decision == Decision.ALLOW
    yield runtime
    store.close()


def test_authorized_read(runtime):
    result = runtime.execute(ReadObject("w-1"), actor=WRITER)
    assert (result.decision, result.data) == (Decision.ALLOW, {"label": "first"})
    assert runtime.materialize("w-1", WRITER).data == {"label": "first"}
    assert runtime.materialize("w-1").data == {"label": "first", "secret": "hidden"}
    assert [obj.id for obj in runtime.query(READER, object_type=KIND)] == ["w-1"]


def test_unauthorized_read_gets_the_uniform_denial(runtime):
    result = runtime.execute(ReadObject("w-1"), actor=STRANGER)
    assert (result.decision, result.deny_reason, result.reason) == (
        Decision.DENY, "READ_NOT_AUTHORIZED", "access denied")
    assert not result.data and result.object_version is None
    assert runtime.materialize("w-1", STRANGER) is None
    assert runtime.query(STRANGER, object_type=KIND) == []
    assert runtime.read_history(STRANGER, "w-1") == []


def test_authorized_transition(runtime):
    result = runtime.execute(TransitionState("w-1", "archive"), actor=WRITER)
    assert (result.decision, result.new_state, result.object_version) == (Decision.ALLOW, "archived", 2)
    stored = runtime.get_object("w-1", raw=True)
    assert (stored.state, stored.version, stored.data) == ("archived", 2, {"label": "first", "secret": "hidden"})


def test_transition_the_lifecycle_does_not_allow(runtime):
    assert runtime.execute(TransitionState("w-1", "archive"), actor=WRITER).decision == Decision.ALLOW
    result = runtime.execute(TransitionState("w-1", "archive"), actor=WRITER)
    assert (result.decision, result.deny_reason) == (Decision.DENY, "LIFECYCLE_INVALID")
    assert runtime.get_object("w-1", raw=True).version == 2


def test_unauthorized_transition(runtime):
    result = runtime.execute(TransitionState("w-1", "archive"), actor=READER)
    assert (result.decision, result.deny_reason) == (Decision.DENY, "ACTOR_CAPABILITY_MISSING")
    result = runtime.execute(TransitionState("w-1", "archive"), actor=STRANGER)
    assert (result.decision, result.deny_reason) == (Decision.DENY, "READ_NOT_AUTHORIZED")
    stored = runtime.get_object("w-1", raw=True)
    assert (stored.state, stored.version) == ("active", 1)


def test_history(runtime):
    runtime.execute(ReadObject("w-1"), actor=WRITER)
    runtime.execute(ReadObject("w-1"), actor=STRANGER)
    runtime.execute(TransitionState("w-1", "archive"), actor=WRITER)
    runtime.execute(TransitionState("w-1", "archive"), actor=WRITER)
    trail = [(e.actor_id, e.action, e.decision.value) for e in runtime.history("w-1")]
    assert trail == [
        ("writer", "create", "ALLOW"),
        ("writer", "read", "ALLOW"),
        ("stranger", "read", "DENY"),
        ("writer", "archive", "ALLOW"),
        ("writer", "archive", "DENY"),
    ]
    accepted = runtime.read_history(WRITER, "w-1")
    assert [(e.action, e.new_state) for e in accepted] == [("create", "active"), ("archive", "archived")]
    assert all("secret" not in (e.details.get("data") or {}) for e in accepted)


def test_observation_is_never_accepted_without_domain_rules(runtime):
    result = runtime.ingest_observation(ExternalObservation(
        object_id="w-1", provider_name="p", external_id="w-1",
        changes={"label": FieldChange(previous_observed="first", observed="drift")},
    ))
    assert result.decision.value == "REQUIRES_REVIEW"
    review = runtime.resolve_review(result.review_case_id, resolution="ACCEPT_EXTERNAL", resolved_by="host")
    assert (review.decision.value, review.reason) == ("REJECT", "VALIDATION_UNAVAILABLE")
    stored = runtime.get_object("w-1", raw=True)
    assert (stored.data["label"], stored.version) == ("first", 1)


class RefusingAdapter(TypeAdapter):
    def __init__(self) -> None:
        self.calls: list[str] = []

    def supports(self, object_type: str) -> bool:
        return object_type == KIND

    def validate_create(self, type_def, data):
        self.calls.append("create")
        return True, [], ""

    def validate_transition(self, obj, type_def, action, actor):
        self.calls.append(action)
        return False, [], "widgets stay active"


def test_a_registered_adapter_takes_precedence():
    store = SQLiteStore(Path(":memory:"))
    adapter = RefusingAdapter()
    types = widget_types()
    types.register(ObjectTypeDefinition(kind="example.other", initial_state="new", states={"new": {}}))
    runtime = GovernedObjectRuntime.configured(
        store=store, type_registry=types, adapters=[adapter],
        extension_registry=TypeExtensionRegistry(), providers=ProviderRegistry(),
        application_registry=ApplicationRegistry(),
    )
    try:
        assert runtime.execute(CreateObject("w-1", KIND, {"label": "first"}), actor=WRITER).decision == Decision.ALLOW
        assert runtime._adapters.resolve(runtime.get_object("w-1", raw=True)) is adapter
        result = runtime.execute(TransitionState("w-1", "archive"), actor=WRITER)
        assert (result.decision, result.deny_reason) == (Decision.DENY, "OBJECT_POLICY_DENIED")
        assert adapter.calls == ["create", "archive"]
        assert runtime.get_object("w-1", raw=True).state == "active"
        # A type the adapter does not support still gets no domain rules.
        other = GovernedObject(id="o-1", type="example.other", state="new")
        assert runtime._adapters.resolve(other) is not adapter
        assert runtime._adapters.for_type("example.other") is None
    finally:
        store.close()
