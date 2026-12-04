# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""A subtype never allows a relationship type its parent refuses, however the
two definitions reach the registry (TYPE-VALID-001)."""
import pytest
import yaml

from governed_objects.domain.command import AddRelationship, CreateObject
from governed_objects.interchange.types import build_type_definition
from governed_objects.persistence.sqlite import SQLiteStore
from governed_objects.runtime.runtime import GovernedObjectRuntime
from governed_objects.types.registry import TypeRegistry, load_type_definition
from governed_objects.types.schema import ObjectTypeDefinition
from tests.fixtures.admission import actor
from tests.fixtures.interchange import STANDARD_REQUIREMENTS
from tests.generic_bootstrap import generic_dependencies

UNSET = object()
WIDER = [[], ['owned_by', 'extra'], ['extra']]


def definition(kind, extends=None, declared=UNSET):
    extra = {} if declared is UNSET else {'relationship_types': declared}
    return ObjectTypeDefinition(kind=kind, extends=extends, states={'open': {}}, extra=extra,
                                actions={'create': {'open': True}, 'add_relationship': {'open': True}})


def registry(*definitions):
    types = TypeRegistry()
    for value in definitions:
        types.register(value)
    return types


def allows(types, kind):
    return [r for r in ('owned_by', 'cites', 'extra') if types.get(kind).allows_relationship_type(r)]


PARENT = definition('Parent', declared=['owned_by', 'cites'])


@pytest.mark.parametrize('declared', [UNSET, None], ids=['absent', 'null'])
@pytest.mark.parametrize('child_first', [False, True])
def test_registration_inherits(declared, child_first):
    values = [PARENT, definition('Child', 'Parent', declared), definition('Grandchild', 'Child')]
    types = registry(*(reversed(values) if child_first else values))
    for kind in ('Child', 'Grandchild'):
        assert allows(types, kind) == ['owned_by', 'cites']


@pytest.mark.parametrize('declared', WIDER, ids=repr)
@pytest.mark.parametrize('child_first', [False, True])
def test_registration_refuses_a_wider_subtype_and_changes_nothing(declared, child_first):
    values = [PARENT, definition('Child', 'Parent', declared)]
    first, second = reversed(values) if child_first else values
    types = registry(first)
    with pytest.raises(ValueError):
        types.register(second)
    assert types.list_types() == [first.kind] and types.get(first.kind) is first


def test_a_grandchild_cannot_widen_through_a_silent_child():
    types = registry(PARENT, definition('Child', 'Parent'))
    with pytest.raises(ValueError):
        types.register(definition('Grandchild', 'Child', ['extra']))


def test_a_subtype_may_narrow():
    types = registry(PARENT, definition('Child', 'Parent', ['cites']), definition('Grandchild', 'Child'))
    assert allows(types, 'Grandchild') == ['cites']


def test_replacing_a_parent_updates_what_was_inherited():
    types = registry(PARENT, definition('Child', 'Parent'))
    types.register(definition('Parent', declared=['extra']))
    assert allows(types, 'Child') == ['extra']
    types.register(definition('Parent'))
    assert allows(types, 'Child') == ['owned_by', 'cites', 'extra']


@pytest.mark.parametrize('parent_declared', [UNSET, []], ids=['absent', 'empty'])
@pytest.mark.parametrize('declared', [UNSET, [], ['extra']], ids=repr)
def test_an_unrestricted_parent_leaves_the_subtype_as_declared(parent_declared, declared):
    child = definition('Child', 'Parent', declared)
    types = registry(definition('Parent', declared=parent_declared), child)
    assert types.get('Child') is child


def test_definitions_are_kept_as_given_when_nothing_is_inherited():
    child = definition('Child', 'Parent', ['cites'])
    types = registry(PARENT, child)
    assert types.get('Parent') is PARENT and types.get('Child') is child


def test_a_subtype_of_a_portable_type_inherits_its_list():
    parent = build_type_definition(
        {'type_identity': 'Portable', 'type_version': '1', 'state_fields': {'title': 'string'},
         'actions': {}, 'relationship_types': ['owned_by']}, STANDARD_REQUIREMENTS)
    assert allows(registry(parent, definition('Child', 'Portable')), 'Child') == ['owned_by']
    with pytest.raises(ValueError):
        registry(parent, definition('Child', 'Portable', []))
    relabelled = parent.model_copy(update={'kind': 'Sub', 'extends': 'Portable', 'extra': {
        'interchange_portable_type': {**parent.extra['interchange_portable_type'], 'relationship_types': []}}})
    with pytest.raises(ValueError):
        registry(parent, relabelled)


def test_the_runtime_enforces_an_inherited_list(tmp_path):
    types = registry(PARENT, definition('Child', 'Parent'))
    runtime = GovernedObjectRuntime(SQLiteStore(tmp_path / 'i.db'), type_registry=types, adapters=[],
                                    **generic_dependencies())
    requester = actor('a')
    refused = runtime.execute(CreateObject('x', 'Child', {}, relationships=[
        {'relation': 'extra', 'target_id': 't'}]), actor=requester)
    assert refused.deny_reason == 'RELATIONSHIP_INVALID'
    assert runtime.execute(CreateObject('x', 'Child', {}), actor=requester).decision == 'ALLOW'
    assert runtime.execute(AddRelationship('x', 'extra', 't'), actor=requester).deny_reason == 'RELATIONSHIP_INVALID'
    runtime._store.close()


def write(directory, name, **raw):
    (directory / f'{name}.yaml').write_text(yaml.dump(raw))
    return directory / f'{name}.yaml'


@pytest.mark.parametrize('declared', WIDER, ids=repr)
@pytest.mark.parametrize('child_name', ['a-child', 'z-child'])
@pytest.mark.parametrize('how', ['directory', 'file'])
def test_yaml_refuses_a_wider_subtype(tmp_path, declared, child_name, how):
    write(tmp_path, 'm-parent', kind='Parent', relationship_types=['owned_by'], states={'open': {}})
    path = write(tmp_path, child_name, kind='Child', extends='Parent', relationship_types=declared)
    with pytest.raises(ValueError):
        if how == 'file':
            load_type_definition(path)
        else:
            TypeRegistry().load_directory(tmp_path)


def test_yaml_null_inherits(tmp_path):
    write(tmp_path, 'parent', kind='Parent', relationship_types=['owned_by'], states={'open': {}})
    path = write(tmp_path, 'child', kind='Child', extends='Parent', relationship_types=None)
    assert load_type_definition(path).allows_relationship_type('extra') is False
    types = TypeRegistry()
    types.load_directory(tmp_path)
    assert allows(types, 'Child') == ['owned_by']
