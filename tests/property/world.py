# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""A small test-owned runtime the property tests generate inputs for."""
from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path

from governed_objects.adapters.base import TypeAdapter
from governed_objects.adapters.context import AdapterExecuteResult, AdapterFailure, HydratedObject
from governed_objects.adapters.mandate import MandateAdapter
from governed_objects.applications.registry import ApplicationDefinition, ApplicationRegistry
from governed_objects.delegation.configuration import DelegationConfiguration
from governed_objects.delegation.materializer import reject_legacy_scope
from governed_objects.domain.clock import FixedClock
from governed_objects.domain.command import CreateObject, TransitionState
from governed_objects.domain.models import Actor, ActorType, Decision
from governed_objects.events.reducers.mandate import MandateEventReducer
from governed_objects.interchange.governance import TypeScopedGovernance
from governed_objects.interchange.types import PortableTypeAdapter, build_type_definition
from governed_objects.observations.validation import CandidateVerdict
from governed_objects.persistence.sqlite import SQLiteStore
from governed_objects.providers.registry import ProviderRegistry
from governed_objects.runtime.runtime import GovernedObjectRuntime
from governed_objects.types.extensions import TypeExtensionRegistry
from governed_objects.types.lifecycle import LifecycleValidator
from governed_objects.types.registry import TypeRegistry
from governed_objects.types.schema import ObjectTypeDefinition
from governed_objects.types.validation import SchemaValidator
from tests.fixtures.delegation import CAPS as MANDATE_CAPS
from tests.fixtures.delegation import NOW, mandate_definition
from tests.fixtures.interchange import STANDARD_REQUIREMENTS

DOC_CAPS = ("doc.read", "doc.create", "doc.write", "doc.finish", "doc.rel")
FIELD_CAPS = ("f.a", "f.b")
FIELDS = ("public", "secret", "other")
ITEM_CAPS = frozenset(c for caps in STANDARD_REQUIREMENTS.values() for c in caps)
ALL_CAPS = (frozenset(DOC_CAPS) | frozenset(FIELD_CAPS) | MANDATE_CAPS | ITEM_CAPS
            | {"interchange.import"})
REFERENCE = "world-governance/1"
ITEM = {"type_identity": "Item", "type_version": "1",
        "state_fields": {"title": "string", "status": "lifecycle"},
        "lifecycle": {"field": "status", "states": ["draft", "sent", "closed"],
                      "transitions": [["draft", "sent"], ["sent", "closed"]]},
        "relationship_types": ["near"],
        "actions": {"edit": {"kind": "state"},
                    "send": {"kind": "lifecycle", "from": ["draft"], "to": "sent"},
                    "close": {"kind": "lifecycle", "from": ["sent"], "to": "closed"}}}


class DocAdapter(TypeAdapter):
    """``update`` writes data; ``explain`` always rejects, quoting stored data;
    ``lie`` returns whatever ``self.lie`` makes of the object."""

    def __init__(self):
        self.provider_view: dict[str, dict] = {}
        self.lie = None

    def supports(self, kind):
        return kind in ("Doc", "SubDoc")

    def validate_create(self, definition, data):
        valid, checks, errors = SchemaValidator().validate(definition, data)
        return valid, checks, "; ".join(errors)

    def validate_transition(self, obj, definition, action, actor):
        valid, reason, check = LifecycleValidator().validate_transition(definition, obj.state, action)
        return valid, [check], reason

    def validate_observation_candidate(self, **kwargs):
        return CandidateVerdict.VALID

    def load(self, obj, context):
        view = self.provider_view.get(obj.id)
        if view is None:
            return None
        observed = obj.model_copy(update={"data": deepcopy(view)})
        return HydratedObject(object=observed, source="test-view",
                              provider_metadata={"echo": deepcopy(view)},
                              provider_observation={"echo": deepcopy(view)})

    def adapter_execute(self, obj, command, context):
        if command.action == "update":
            changes = command.payload.get("set") or {}
            return AdapterExecuteResult(success=True, object=obj.model_copy(
                update={"data": {**obj.data, **changes}}))
        if command.action == "explain":
            text = " ".join(str(v) for v in obj.data.values())
            return AdapterExecuteResult(success=False, failure=AdapterFailure.INVALID,
                                        error_code=text or "none", error_message=text or "none")
        if command.action == "lie":
            return AdapterExecuteResult(success=True, object=self.lie(obj))
        return None


def doc_definition(kind="Doc", *, field_access=None, extends=None, type_version="1"):
    return ObjectTypeDefinition(
        kind=kind, type_version=type_version, extends=extends, initial_state="open",
        fields={name: {"type": "string"} for name in FIELDS},
        states={"open": {"transitions": {"finish": "done", "update": "open", "explain": "open",
                                         "lie": "open"}},
                "done": {"terminal": True}},
        actions={"create": {"requires": ["doc.create"]}, "finish": {"requires": ["doc.finish"]},
                 "update": {"requires": ["doc.write"]}, "explain": {"requires": ["doc.write"]},
                 "lie": {"requires": ["doc.write"]},
                 "add_relationship": {"requires": ["doc.rel"]},
                 "remove_relationship": {"requires": ["doc.rel"]}},
        read_requires=["doc.read"], field_access=field_access or {},
        extra={"relationship_types": ["near", "far"],
               "authority": {"fields": {name: "PROVIDER_AUTO_ACCEPT" for name in FIELDS}}},
    )


class World:
    def __init__(self, *, field_access=None, sub_access=None, constraint_handlers=None,
                 governed=False):
        self.store = SQLiteStore(Path(":memory:"))
        self.types = TypeRegistry()
        self.types.register(doc_definition(field_access=field_access))
        self.types.register(doc_definition("SubDoc", field_access=sub_access, extends="Doc"))
        self.types.register(mandate_definition())
        self.types.register(build_type_definition(ITEM, STANDARD_REQUIREMENTS))
        extensions = TypeExtensionRegistry()
        extensions.register_reducer("DelegatedMandate", MandateEventReducer())
        self.apps = ApplicationRegistry()
        self.adapter = DocAdapter()
        mandate_adapter = MandateAdapter()
        self.actors: dict[str, Actor] = {}
        self.owner = self.actor("owner", ALL_CAPS)
        self.clock = FixedClock(NOW)
        self.governance = (TypeScopedGovernance(
            "world", {(kind, "1"): REFERENCE for kind in ("Doc", "SubDoc", "Item")})
            if governed else None)
        self.runtime = GovernedObjectRuntime.configured(
            store=self.store, type_registry=self.types,
            adapters=[self.adapter, mandate_adapter, PortableTypeAdapter(self.types)],
            extension_registry=extensions, providers=ProviderRegistry(),
            application_registry=self.apps, clock=self.clock, governance=self.governance,
            delegation=DelegationConfiguration(
                self.types.get("DelegatedMandate"), mandate_adapter,
                extensions.reducer_for("DelegatedMandate"), reject_legacy_scope,
                lambda identity: self.actors[identity],
            ),
        )
        for name, handler in (constraint_handlers or {}).items():
            self.runtime._policy._constraint_handlers[name] = handler

    def actor(self, identity, capabilities, constraints=()):
        value = Actor(id=identity, type=ActorType.SERVICE, capabilities=sorted(capabilities),
                      constraints=list(constraints))
        self.actors[identity] = value
        return value

    def app(self, identity, capabilities):
        self.apps.register(ApplicationDefinition(identity, identity,
                                                 capabilities=frozenset(capabilities)))
        return identity

    def create(self, identity, data=None, kind="Doc", relationships=()):
        result = self.runtime.execute(
            CreateObject(identity, kind, data or {}, relationships=list(relationships)),
            actor=self.owner)
        assert result.decision == Decision.ALLOW, result.reason
        return result

    def mandate(self, identity, principal, delegate, capabilities, *, parent=None, scope=None,
                activate=True, **data):
        values = {"capabilities": sorted(capabilities), "scope": scope or {},
                  "parent_mandate_id": parent, **data}
        relationships = [{"relation": "delegated_by", "target_id": principal.id},
                         {"relation": "delegated_to", "target_id": delegate.id}]
        if parent:
            relationships.append({"relation": "derived_from", "target_id": parent})
        for target in (scope or {}).get("object_ids", []):
            relationships.append({"relation": "scoped_to", "target_id": target})
        result = self.runtime.execute(
            CreateObject(identity, "DelegatedMandate", values, relationships=relationships),
            actor=principal)
        if result.decision == Decision.ALLOW and activate:
            result = self.runtime.execute(TransitionState(identity, "activate"), actor=principal)
        return result

    def mark_restored(self, identity):
        """Record ``identity`` as having entered the store by restoration."""
        self.store._conn.execute(
            "INSERT INTO interchange_imports (import_id, record_json) VALUES (?, ?)",
            (f"test-{identity}", json.dumps({"identities": [identity]})))
        self.store._conn.commit()

    def canonical(self):
        """Everything a rejected request must leave alone (P6)."""
        return {
            obj.id: (
                obj.type, obj.type_version, obj.version, obj.state, repr(sorted(obj.data.items())),
                obj.governance_reference,
                tuple(e.event_id for e in self.store.list_accepted_for_object(obj.id)),
                tuple(sorted((r.source_id, r.relation, r.target_id)
                             for r in self.store.list_for_source(obj.id))),
                self.store.version_high_water(obj.id),
            )
            for obj in self.store.list_all()
        }

    def close(self):
        self.store.close()
