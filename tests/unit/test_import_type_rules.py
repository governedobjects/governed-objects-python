# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Restoring complete history refuses what the type would never have accepted:
a creation outside the initial state, or an undeclared relationship type."""
import sys
from pathlib import Path

import pytest

from governed_objects.interchange import (
    GOVERNANCE_REFERENCE_MODEL, HISTORY_COMPLETENESS, HISTORY_POSITION_MODEL, SPEC_REVISION,
)
from governed_objects.interchange.governance import TypeScopedGovernance
from governed_objects.interchange.importer import (
    HISTORY_NOT_VALID_FOR_TYPE, ImportBundle, ImportEntry, ImportEvidence, ImportObject, ImportRefused,
    ImportRelationship,
)
from governed_objects.interchange.types import PortableTypeAdapter, build_type_definition
from governed_objects.persistence.sqlite import SQLiteStore
from governed_objects.runtime.runtime import GovernedObjectRuntime
from governed_objects.types.registry import TypeRegistry
from tests.fixtures.admission import actor
from tests.fixtures.interchange import GRANT_CAPABILITIES, STANDARD_REQUIREMENTS
from tests.generic_bootstrap import generic_dependencies

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'conformance-adapter'))
import adapter as shipped  # noqa: E402

from tests.unit.test_replay_reconstruction import send, session  # noqa: E402,F401

IMPORTER = actor('restorer', *(c for caps in GRANT_CAPABILITIES.values() for c in caps))
LIFECYCLE = {'field': 'status', 'states': ['draft', 'review', 'approved'],
             'transitions': [['draft', 'review'], ['review', 'approved']]}


def ticket(identity, **lifecycle):
    return {'type_identity': identity, 'type_version': '1',
            'state_fields': {'title': 'string', 'status': 'lifecycle'},
            'lifecycle': {**LIFECYCLE, **lifecycle}, 'relationship_types': ['owned_by'],
            'actions': {'approve': {'kind': 'lifecycle', 'from': ['review'], 'to': 'approved'}}}


@pytest.fixture
def rt(tmp_path):
    types = TypeRegistry()
    types.register(build_type_definition(ticket('First'), STANDARD_REQUIREMENTS))
    types.register(build_type_definition(ticket('Declared', initial='review'), STANDARD_REQUIREMENTS))
    runtime = GovernedObjectRuntime(
        SQLiteStore(tmp_path / 'in.db'), type_registry=types, adapters=[PortableTypeAdapter(types)],
        governance=TypeScopedGovernance('local', {(k, '1'): 'ref' for k in ('First', 'Declared')}),
        **generic_dependencies())
    yield runtime
    runtime._store.close()


def rel(relation):
    return ImportRelationship('t', relation, 'x')


def bundle(kind, created, *, baseline=(), later=(), final=None):
    """``later`` is a sequence of (effect, content) following the creation."""
    entries = [('create', {'post_image': {'title': 't', 'status': created},
                           'baseline_relationships': tuple(baseline)}), *later]
    history = tuple(ImportEntry(position=i, effect=effect, type_identity=kind, type_version='1',
                                resulting_object_version=str(i), evidence=ImportEvidence(actor='then'),
                                **content)
                    for i, (effect, content) in enumerate(entries, 1))
    present = list(baseline)
    for effect, content in later:
        if effect == 'relationship_add':
            present.append(content['relationship'])
        elif effect == 'relationship_remove':
            present.remove(content['relationship'])
    state = {'title': 't', 'status': final or created}
    return ImportBundle(
        objects=(ImportObject('t', kind, '1', 'ref', state, tuple(present), str(len(history)), history),),
        closed=False, spec_revision=SPEC_REVISION, history_completeness=HISTORY_COMPLETENESS,
        history_position_model=HISTORY_POSITION_MODEL, governance_reference_model=GOVERNANCE_REFERENCE_MODEL)


def assert_refused(runtime, value):
    with pytest.raises(ImportRefused) as refusal:
        runtime.import_interchange_bundle(value, actor=IMPORTER)
    assert refusal.value.code == HISTORY_NOT_VALID_FOR_TYPE, str(refusal.value)
    assert runtime._store.list_all() == [] and runtime._store.list_for_source('t') == []


@pytest.mark.parametrize('kind,created', [('First', 'review'), ('First', 'approved'),
                                          ('Declared', 'draft'), ('Declared', 'approved')])
def test_a_creation_outside_the_initial_state_is_refused(rt, kind, created):
    assert_refused(rt, bundle(kind, created))


@pytest.mark.parametrize('kind,created', [('First', 'draft'), ('Declared', 'review')])
def test_a_creation_in_the_initial_state_is_restored(rt, kind, created):
    rt.import_interchange_bundle(bundle(kind, created, baseline=[rel('owned_by')]), actor=IMPORTER)
    assert rt._store.get('t').state == created


UNDECLARED = {
    'baseline': {'baseline': [rel('cites')]},
    'addition': {'later': [('relationship_add', {'relationship': rel('cites')})]},
    'added-then-removed': {'later': [('relationship_add', {'relationship': rel('cites')}),
                                     ('relationship_remove', {'relationship': rel('cites')})]},
    'baseline-then-removed': {'baseline': [rel('cites')],
                              'later': [('relationship_remove', {'relationship': rel('cites')})]},
}


@pytest.mark.parametrize('name', sorted(UNDECLARED))
def test_an_undeclared_relationship_type_is_refused(rt, name):
    assert_refused(rt, bundle('First', 'draft', **UNDECLARED[name]))


@pytest.mark.parametrize('case', ['state', 'relationship'])
def test_adapter_restore_is_refused_the_same_way(session, case):
    created = {'title': 't', 'status': 'active' if case == 'state' else 'draft'}
    relationships = [{'type': 'cites', 'target': 'x'}] if case == 'relationship' else []
    response = send(session, 'restore', actor='restorer', objects=[{
        'canonical_identity': 'r-1', 'type_identity': shipped.RECORD, 'type_version': '1',
        'accepted_state': created, 'relationships': relationships, 'current_object_version': '1',
        'history': [{'position': 1, 'effect': 'create', 'resulting_object_version': '1', 'actor': 'then',
                     'post_image': created, 'baseline_relationships': relationships}],
    }])
    assert response['outcome'] == 'REFUSED' and response['outcome_native'] == HISTORY_NOT_VALID_FOR_TYPE
    assert session._store.list_all() == []
