# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""A declared initial state is honoured and checked on every way a type is
built, and the shipped adapter forwards what a fixture declares."""
import sys
from pathlib import Path

import pytest
import yaml

from governed_objects.domain.command import CreateObject
from governed_objects.interchange.types import PortableTypeAdapter, PortableTypeError, build_type_definition
from governed_objects.persistence.sqlite import SQLiteStore
from governed_objects.runtime.runtime import GovernedObjectRuntime
from governed_objects.types.registry import TypeRegistry, load_type_definition
from governed_objects.types.schema import ObjectTypeDefinition
from tests.fixtures.admission import actor
from tests.fixtures.interchange import GRANT_CAPABILITIES, STANDARD_REQUIREMENTS
from tests.generic_bootstrap import generic_dependencies

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'conformance-adapter'))
import adapter as shipped  # noqa: E402
import fixture_types as ft  # noqa: E402

from tests.unit.test_replay_reconstruction import FIXTURES  # noqa: E402

WRITER = actor('writer', *(c for caps in GRANT_CAPABILITIES.values() for c in caps))


def portable(**lifecycle):
    return {'type_identity': 'Ticket', 'type_version': '1',
            'state_fields': {'title': 'string', 'status': 'lifecycle'},
            'lifecycle': {'field': 'status', 'states': ['draft', 'review'],
                          'transitions': [['draft', 'review']], **lifecycle},
            'actions': {}}


def test_the_declared_initial_state_is_the_creation_state(tmp_path):
    types = TypeRegistry()
    types.register(build_type_definition(portable(initial='review'), STANDARD_REQUIREMENTS))
    runtime = GovernedObjectRuntime(SQLiteStore(tmp_path / 't.db'), type_registry=types,
                                    adapters=[PortableTypeAdapter(types)], **generic_dependencies())
    refused = runtime.execute(CreateObject('d', 'Ticket', {'title': 't'}, state='draft'), actor=WRITER)
    assert refused.deny_reason == 'STATE_INVALID'
    created = runtime.execute(CreateObject('r', 'Ticket', {'title': 't'}), actor=WRITER)
    assert created.decision == 'ALLOW' and created.new_state == 'review'
    runtime._store.close()


@pytest.mark.parametrize('lifecycle', [{}, {'initial': None}, {'initial': ''}], ids=repr)
def test_without_a_declaration_the_first_state_is_initial(lifecycle):
    assert build_type_definition(portable(**lifecycle), STANDARD_REQUIREMENTS).default_state() == 'draft'


@pytest.mark.parametrize('lifecycle', [{'initial': 'gone'}, {'initial': 5}, {'initial': ['draft']},
                                       {'states': [], 'transitions': []}], ids=repr)
def test_an_undeclared_initial_state_is_refused(lifecycle):
    with pytest.raises(PortableTypeError):
        build_type_definition(portable(**lifecycle), STANDARD_REQUIREMENTS)


@pytest.mark.parametrize('initial', ['gone', ''])
def test_a_definition_cannot_start_outside_its_states(initial):
    with pytest.raises(ValueError):
        ObjectTypeDefinition(kind='K', states={'open': {}}, initial_state=initial)


def test_a_definition_without_states_may_name_its_initial_state():
    assert ObjectTypeDefinition(kind='K', initial_state='open').default_state() == 'open'


def test_registration_checks_a_definition_altered_after_construction():
    altered = ObjectTypeDefinition(kind='K', states={'open': {}}).model_copy(update={'initial_state': 'gone'})
    types = TypeRegistry()
    with pytest.raises(ValueError):
        types.register(altered)
    assert types.list_types() == []


@pytest.mark.parametrize('how', ['directory', 'file', 'inherited'])
def test_yaml_loading_checks_the_initial_state(tmp_path, how):
    base = {'kind': 'Base', 'states': {'open': {}}}
    if how == 'inherited':
        (tmp_path / 'base.yaml').write_text(yaml.dump(base))
        path = tmp_path / 'child.yaml'
        path.write_text(yaml.dump({'kind': 'Child', 'extends': 'Base', 'initial_state': 'gone'}))
    else:
        path = tmp_path / 'base.yaml'
        path.write_text(yaml.dump({**base, 'initial_state': 'gone'}))
    with pytest.raises(ValueError):
        if how == 'file':
            load_type_definition(path)
        else:
            TypeRegistry().load_directory(tmp_path)


# --- conformance adapter -----------------------------------------------------

def fixtures(type_id, **changes):
    spec = {**FIXTURES['types'][type_id], **changes}
    return {'actors': FIXTURES['actors'], 'types': {type_id: spec}}


@pytest.mark.parametrize('type_id', [shipped.WORK_ITEM, shipped.RECORD])
def test_adapter_honours_a_fixtures_initial_state(type_id):
    lifecycle = {**FIXTURES['types'][type_id]['lifecycle'], 'initial': 'active'}
    value = shipped.AdapterSession()
    value.define_fixture_types({'fixtures': fixtures(type_id, lifecycle=lifecycle, create_defaults={})})
    response = value.handle({'op': 'create', 'actor': 'writer', 'object_id': 'o-1', 'type': type_id,
                             'initial_state': {'title': 't'}})
    assert response['outcome'] == 'ACCEPTED', response
    assert response['semantic_view']['accepted_state']['status'] == 'active'
    value._close_store()
    value._tmpdir.cleanup()


@pytest.mark.parametrize('type_id', [shipped.WORK_ITEM, shipped.RECORD])
def test_adapter_keeps_a_fixtures_relationship_types(type_id):
    value = shipped.AdapterSession()
    value.define_fixture_types({'fixtures': fixtures(type_id, relationship_types=['owned_by'])})
    base = {'actor': 'writer', 'object_id': 'o-1', 'type': type_id, 'initial_state': {'title': 't'}}
    refused = value.handle({'op': 'create', **base, 'relationships': [{'type': 'cites', 'target': 'x'}]})
    assert refused['outcome'] == 'SEMANTICALLY_INVALID'
    assert value.handle({'op': 'create', **base})['outcome'] == 'ACCEPTED'
    added = value.handle({'op': 'add_relationship', 'actor': 'writer', 'object_id': 'o-1',
                          'relationship': {'type': 'cites', 'target': 'x'}})
    assert added['outcome'] == 'SEMANTICALLY_INVALID'
    value._close_store()
    value._tmpdir.cleanup()


def test_a_fixture_without_relationship_types_allows_any():
    spec = {k: v for k, v in FIXTURES['types'][shipped.WORK_ITEM].items() if k != 'relationship_types'}
    assert ft.legacy_definition(shipped.WORK_ITEM, spec).allows_relationship_type('anything')
