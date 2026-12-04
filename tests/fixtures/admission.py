# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Test-owned synthetic types for command admission and result-shaping tests."""
from governed_objects.adapters.base import TypeAdapter
from governed_objects.domain.models import Actor, ActorType
from governed_objects.persistence.sqlite import SQLiteStore
from governed_objects.runtime.runtime import GovernedObjectRuntime
from governed_objects.types.lifecycle import LifecycleValidator
from governed_objects.types.registry import TypeRegistry
from governed_objects.types.schema import ObjectTypeDefinition
from governed_objects.types.validation import SchemaValidator
from tests.generic_bootstrap import generic_dependencies, synthetic_extensions

RECORD = 'Ledger'
NOTE = 'Note'
SECRET = 'hidden-field-value-7731'
LABEL = 'visible-label-5524'
TARGET = 'related-target-9046'


def actor(identity, *caps):
    return Actor(id=identity, type=ActorType.SERVICE, capabilities=list(caps))


WRITE = ('ledger.create', 'ledger.write', 'ledger.link')
OWNER = actor('owner', 'ledger.read', 'ledger.secret', *WRITE)
PARTIAL = actor('partial', 'ledger.read', *WRITE)
BLIND = actor('blind', *WRITE)
NOTETAKER = actor('notetaker', 'note.create')


class LedgerAdapter(TypeAdapter):
    """Withholds the ``secret`` field from readers lacking ``ledger.secret``."""

    def supports(self, kind):
        return kind in (RECORD, NOTE)

    def validate_create(self, definition, data):
        valid, checks, errors = SchemaValidator().validate(definition, data)
        return valid, checks, '; '.join(errors)

    def validate_transition(self, obj, definition, action, requester):
        valid, reason, check = LifecycleValidator().validate_transition(definition, obj.state, action)
        return valid, [check], reason

    def filter_read_data(self, obj, definition, requester, fields):
        denied = [k for k in obj.data if k == 'secret' and 'ledger.secret' not in requester.capabilities]
        return {k: v for k, v in obj.data.items() if k not in denied}, denied


def ledger_runtime(path):
    types = TypeRegistry()
    types.register(ObjectTypeDefinition(
        kind=RECORD, type_version='1', initial_state='drafting',
        states={'drafting': {'transitions': {'touch': 'drafting', 'submit': 'submitted'}},
                'submitted': {'transitions': {'approve': 'approved'}},
                'approved': {'terminal': True}},
        fields={'label': {'type': 'string', 'required': True},
                'secret': {'type': 'string', 'required': True}},
        actions={'create': {'requires': ['ledger.create']},
                 **{name: {'requires': ['ledger.write']} for name in ('touch', 'submit')},
                 'approve': {'requires': ['ledger.approve']},
                 'add_relationship': {'requires': ['ledger.link']},
                 'remove_relationship': {'requires': ['ledger.link']}},
        read_requires=['ledger.read'],
    ))
    types.register(ObjectTypeDefinition(
        kind=NOTE, type_version='1', initial_state='open', states={'open': {}},
        fields={'label': {'type': 'string', 'required': True}},
        actions={'create': {'requires': ['note.create']}}, read_requires=['note.read'],
    ))
    return GovernedObjectRuntime(
        SQLiteStore(path), type_registry=types, adapters=[LedgerAdapter()],
        **generic_dependencies(extensions=synthetic_extensions(RECORD)),
    )


def canonical(runtime):
    """Everything a refused request must leave unchanged, for every object."""
    return {obj.id: (
        obj.model_dump(mode='json'), runtime._store.version_high_water(obj.id),
        [event.model_dump(mode='json') for event in runtime.accepted_history(obj.id)],
        sorted((r.source_id, r.relation, r.target_id) for r in runtime.canonical_relationships(obj.id)),
    ) for obj in runtime._store.list_all()}
