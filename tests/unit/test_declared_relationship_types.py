# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""A type's non-empty list of relationship types bounds what its objects may
assert (TYPE-VALID-001). An empty or absent list allows any type."""
import pytest
import yaml

from governed_objects.domain.command import AddRelationship, CreateObject, RemoveRelationship
from governed_objects.interchange.types import PortableTypeAdapter, build_type_definition
from governed_objects.persistence.sqlite import SQLiteStore
from governed_objects.relationships.canonical import canonical_relationship
from governed_objects.runtime.runtime import GovernedObjectRuntime
from governed_objects.types.registry import TypeRegistry
from tests.fixtures.admission import actor, canonical
from tests.fixtures.interchange import GRANT_CAPABILITIES, STANDARD_REQUIREMENTS
from tests.generic_bootstrap import generic_dependencies

WRITER = actor('writer', *(c for caps in GRANT_CAPABILITIES.values() for c in caps),
               'doc.create', 'doc.read', 'doc.link')
OUTSIDER = actor('outsider')


def portable(identity, **extra):
    return build_type_definition({
        'type_identity': identity, 'type_version': '1', 'state_fields': {'title': 'string'},
        'actions': {}, **extra,
    }, STANDARD_REQUIREMENTS)


@pytest.fixture
def rt(tmp_path):
    types = TypeRegistry()
    types.register(portable('Closed', relationship_types=['owned_by', 'cites']))
    types.register(portable('Empty', relationship_types=[]))
    types.register(portable('Absent'))
    directory = tmp_path / 'types'
    directory.mkdir()
    base = {'version': '1', 'schema': {'title': {'type': 'string'}}, 'states': {'open': {}},
            'read_requires': ['doc.read'],
            'actions': {'create': {'requires': ['doc.create']},
                        'add_relationship': {'requires': ['doc.link']},
                        'remove_relationship': {'requires': ['doc.link']}}}
    (directory / 'document.yaml').write_text(yaml.dump({
        'kind': 'Document', 'relationship_types': ['owned_by', 'cites'], **base}))
    (directory / 'memo.yaml').write_text(yaml.dump({'kind': 'Memo', 'extends': 'Document'}))
    declared = TypeRegistry()
    declared.load_directory(directory)
    for kind in ('Document', 'Memo'):
        types.register(declared.get(kind))
    runtime = GovernedObjectRuntime(SQLiteStore(tmp_path / 'types.db'), type_registry=types,
                                    adapters=[PortableTypeAdapter(types)], **generic_dependencies())
    yield runtime
    runtime._store.close()


def create(runtime, kind, *relations):
    return runtime.execute(CreateObject(
        'o-1', kind, {'title': 't'},
        relationships=[{'relation': r, 'target_id': 'x'} for r in relations]), actor=WRITER)


def assert_invalid(runtime, before, result):
    assert result.decision == 'DENY'
    assert result.outcome_category == 'SEMANTICALLY_INVALID'
    assert result.deny_reason == 'RELATIONSHIP_INVALID'
    assert canonical(runtime) == before


@pytest.mark.parametrize('kind', ['Closed', 'Document', 'Memo'])
def test_create_refuses_an_undeclared_relationship_type(rt, kind):
    before = canonical(rt)
    assert_invalid(rt, before, create(rt, kind, 'owned_by', 'controls'))
    assert rt._store.get('o-1') is None and rt.canonical_relationships('o-1') == []


@pytest.mark.parametrize('kind', ['Closed', 'Document', 'Memo'])
def test_add_refuses_an_undeclared_relationship_type(rt, kind):
    assert create(rt, kind, 'owned_by').decision == 'ALLOW'
    before = canonical(rt)
    assert_invalid(rt, before, rt.execute(AddRelationship('o-1', 'controls', 'x'), actor=WRITER))
    assert rt.execute(AddRelationship('o-1', 'cites', 'x'), actor=WRITER).decision == 'ALLOW'


@pytest.mark.parametrize('kind', ['Empty', 'Absent'])
def test_an_empty_or_absent_list_allows_any_type(rt, kind):
    assert create(rt, kind, 'anything').decision == 'ALLOW'
    assert rt.execute(AddRelationship('o-1', 'whatever', 'x'), actor=WRITER).decision == 'ALLOW'


def test_declared_types_are_not_reported_to_an_unauthorized_requester(rt):
    assert create(rt, 'Closed').decision == 'ALLOW'
    for relation in ('cites', 'controls'):
        result = rt.execute(AddRelationship('o-1', relation, 'x'), actor=OUTSIDER)
        assert result.outcome_category == 'AUTHORIZATION_DENIED'


def test_a_stored_undeclared_relationship_can_still_be_removed(rt):
    assert create(rt, 'Closed').decision == 'ALLOW'
    rt._store.add(canonical_relationship('o-1', 'controls', 'x'))
    assert rt.execute(RemoveRelationship('o-1', 'controls', 'x'), actor=WRITER).decision == 'ALLOW'
    assert rt.canonical_relationships('o-1') == []
