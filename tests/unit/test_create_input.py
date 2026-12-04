# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Every path that creates an identity or a relationship rejects an empty or
malformed one with a governed result, and changes nothing."""
import sys
from pathlib import Path

import pytest

from governed_objects.delegation.service import MandateValidationError
from governed_objects.domain.command import AddRelationship, CreateObject, RemoveRelationship
from governed_objects.interchange import (
    GOVERNANCE_REFERENCE_MODEL, HISTORY_COMPLETENESS, HISTORY_POSITION_MODEL, SPEC_REVISION,
)
from governed_objects.interchange.governance import TypeScopedGovernance
from governed_objects.interchange.importer import (
    ImportBundle, ImportEntry, ImportEvidence, ImportObject, ImportRefused, ImportRelationship,
)
from governed_objects.interchange.types import PortableTypeAdapter, build_type_definition
from governed_objects.persistence.sqlite import SQLiteStore
from governed_objects.providers.binding import ProviderBinding
from governed_objects.registration.service import RegistrationRefused
from governed_objects.runtime.runtime import GovernedObjectRuntime
from governed_objects.types.registry import TypeRegistry
from tests.fixtures.admission import NOTE, OWNER, RECORD, actor, canonical, ledger_runtime
from tests.fixtures.delegation import DELEGATE, OWNER as PRINCIPAL, build, snapshot
from tests.fixtures.interchange import GRANT_CAPABILITIES, STANDARD_REQUIREMENTS
from tests.generic_bootstrap import generic_dependencies

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'conformance-adapter'))
import adapter as shipped  # noqa: E402

from tests.unit.test_replay_reconstruction import send, session  # noqa: E402,F401

WRITER = actor('writer', 'note.create', 'ledger.create', 'ledger.link', 'ledger.read')
DATA = {'label': 'l', 'secret': 's'}
BAD_IDS = ['', None, 5, b'x', ['x']]


@pytest.fixture
def rt(tmp_path):
    runtime = ledger_runtime(tmp_path / 'create.db')
    yield runtime
    runtime._store.close()


def assert_invalid(result):
    assert result.decision == 'DENY'
    assert result.outcome_category == 'SEMANTICALLY_INVALID', result.deny_reason


@pytest.mark.parametrize('object_id', BAD_IDS, ids=repr)
@pytest.mark.parametrize('requester', [WRITER, actor('outsider')], ids=lambda a: a.id)
def test_create_requires_a_non_empty_string_identity(rt, object_id, requester):
    before = canonical(rt)
    for _ in range(2):
        result = rt.execute(CreateObject(object_id, NOTE, {'label': 'x'}), actor=requester)
        assert_invalid(result)
    assert canonical(rt) == before and rt._store.list_all() == []


@pytest.mark.parametrize('object_id', BAD_IDS, ids=repr)
def test_mandate_creation_requires_an_identity(tmp_path, object_id):
    runtime, _ = build(tmp_path / 'm.db')
    before = snapshot(runtime)
    result = runtime.execute(CreateObject(object_id, 'DelegatedMandate', {'capabilities': ['signal.read']},
        relationships=[{'relation': 'delegated_by', 'target_id': 'owner'},
                       {'relation': 'delegated_to', 'target_id': 'delegate'}]), actor=PRINCIPAL)
    assert_invalid(result)
    with pytest.raises(MandateValidationError):
        runtime.mandates.create_mandate(mandate_id=object_id, principal=PRINCIPAL,
                                        delegate_actor_id=DELEGATE.id,
                                        capabilities=frozenset({'signal.read'}))
    assert snapshot(runtime) == before
    runtime._store.close()


@pytest.mark.parametrize('object_id', BAD_IDS, ids=repr)
def test_registration_requires_an_identity(rt, object_id):
    with pytest.raises(RegistrationRefused):
        rt.registration.register_with_binding(
            object_id, NOTE, ProviderBinding(provider_type='local', provider_name='local'),
            context=rt.context)
    assert rt._store.list_all() == []


BAD_ENTRIES = {
    'empty-both': {'relation': '', 'target_id': ''},
    'empty-relation': {'relation': '', 'target_id': 'x'},
    'empty-target': {'relation': 'near', 'target_id': ''},
    'no-relation': {'target_id': 'x'},
    'no-target': {'relation': 'near'},
    'number-relation': {'relation': 5, 'target_id': 'x'},
    'number-target': {'relation': 'near', 'target_id': 5},
    'list-target': {'relation': 'near', 'target_id': ['x']},
    'number-target-type': {'relation': 'near', 'target_id': 'x', 'target_type': 5},
    'not-a-mapping': 'near',
    'nothing': None,
    'pair': ('near', 'x'),
}


@pytest.mark.parametrize('name', sorted(BAD_ENTRIES))
@pytest.mark.parametrize('kind', [RECORD, NOTE])
def test_create_refuses_a_malformed_relationship_entry(rt, name, kind):
    result = rt.execute(CreateObject('n', kind, DATA, relationships=[
        {'relation': 'near', 'target_id': 'fine'}, BAD_ENTRIES[name]]), actor=WRITER)
    assert_invalid(result)
    assert result.deny_reason == 'RELATIONSHIP_INVALID'
    assert rt._store.list_all() == [] and rt._store.list_for_source('n') == []


@pytest.mark.parametrize('value', [5, True, 'near', {'relation': 'near', 'target_id': 'x'}], ids=repr)
def test_create_refuses_relationships_that_are_not_a_list(rt, value):
    result = rt.execute(CreateObject('n', RECORD, DATA, relationships=value), actor=WRITER)
    assert_invalid(result)
    assert rt._store.list_all() == []


@pytest.mark.parametrize('name', sorted(BAD_ENTRIES))
def test_mandate_create_refuses_a_malformed_relationship_entry(tmp_path, name):
    runtime, _ = build(tmp_path / 'm.db')
    before = snapshot(runtime)
    result = runtime.execute(CreateObject('m', 'DelegatedMandate', {'capabilities': ['signal.read']},
        relationships=[{'relation': 'delegated_by', 'target_id': 'owner'},
                       {'relation': 'delegated_to', 'target_id': 'delegate'}, BAD_ENTRIES[name]]),
        actor=PRINCIPAL)
    assert_invalid(result)
    assert snapshot(runtime) == before
    runtime._store.close()


@pytest.mark.parametrize('make', [
    lambda items: (item for item in items), lambda items: iter(items), tuple,
    lambda items: map(dict, items),
], ids=['generator', 'iterator', 'tuple', 'map'])
def test_single_pass_relationships_are_all_created(rt, make):
    command = CreateObject('n', RECORD, DATA, relationships=make(
        [{'relation': 'near', 'target_id': 'x'}, {'relation': 'near', 'target_id': 'y'}]))
    assert rt.execute(command, actor=WRITER).decision == 'ALLOW'
    assert sorted(r.target_id for r in rt.canonical_relationships('n')) == ['x', 'y']
    assert len(rt.accepted_history('n')[0].details['relationships']) == 2
    # The same command object keeps meaning the same thing.
    assert len(command.payload['relationships']) == 2


@pytest.mark.parametrize('relation,target,target_type', [
    ('', 'x', None), ('near', '', None), (5, 'x', None), ('near', 5, None),
    (['near'], 'x', None), ('near', 'x', 5),
], ids=repr)
def test_add_relationship_refuses_a_malformed_entry(rt, relation, target, target_type):
    assert rt.execute(CreateObject('o', RECORD, DATA), actor=OWNER).decision == 'ALLOW'
    before = canonical(rt)
    result = rt.execute(AddRelationship('o', relation, target, target_type=target_type), actor=OWNER)
    assert_invalid(result)
    assert canonical(rt) == before


@pytest.mark.parametrize('relation,target', [('', 'x'), (5, 'x'), ('near', 5), (['near'], 'x')], ids=repr)
def test_remove_relationship_refuses_a_malformed_entry(rt, relation, target):
    assert rt.execute(CreateObject('o', RECORD, DATA), actor=OWNER).decision == 'ALLOW'
    before = canonical(rt)
    assert_invalid(rt.execute(RemoveRelationship('o', relation, target), actor=OWNER))
    assert canonical(rt) == before


# --- import ------------------------------------------------------------------

IMPORTER = actor('restorer', *(c for caps in GRANT_CAPABILITIES.values() for c in caps))


@pytest.fixture
def receiver(tmp_path):
    types = TypeRegistry()
    types.register(build_type_definition(
        {'type_identity': 'Doc', 'type_version': '1', 'state_fields': {'title': 'string'}, 'actions': {}},
        STANDARD_REQUIREMENTS))
    runtime = GovernedObjectRuntime(
        SQLiteStore(tmp_path / 'in.db'), type_registry=types, adapters=[PortableTypeAdapter(types)],
        governance=TypeScopedGovernance('local', {('Doc', '1'): 'ref'}), **generic_dependencies())
    yield runtime
    runtime._store.close()


def entry(position, effect, **content):
    return ImportEntry(position=position, effect=effect, type_identity='Doc', type_version='1',
                       resulting_object_version=str(position), evidence=ImportEvidence(actor='then'), **content)


def bundle(ident, relationships=(), history=None):
    history = history or (entry(1, 'create', post_image={'title': 't'},
                                baseline_relationships=tuple(relationships)),)
    return ImportBundle(
        objects=(ImportObject(ident, 'Doc', '1', 'ref', {'title': 't'}, tuple(relationships),
                              str(len(history)), history),),
        closed=False, spec_revision=SPEC_REVISION, history_completeness=HISTORY_COMPLETENESS,
        history_position_model=HISTORY_POSITION_MODEL, governance_reference_model=GOVERNANCE_REFERENCE_MODEL)


def assert_not_imported(runtime, value):
    with pytest.raises(ImportRefused) as refusal:
        runtime.import_interchange_bundle(value, actor=IMPORTER)
    assert refusal.value.code == 'MALFORMED_ARTIFACT'
    assert runtime._store.list_all() == []


@pytest.mark.parametrize('ident', BAD_IDS, ids=repr)
def test_import_requires_a_non_empty_string_identity(receiver, ident):
    assert_not_imported(receiver, bundle(ident))


@pytest.mark.parametrize('relation,target', [('', 'x'), ('near', ''), (5, 'x'), ('near', 5)], ids=repr)
@pytest.mark.parametrize('where', ['baseline', 'history'])
def test_import_refuses_a_malformed_relationship(receiver, relation, target, where):
    rel = ImportRelationship('d', relation, target)
    if where == 'baseline':
        value = bundle('d', [rel])
    else:
        value = bundle('d', [rel], (entry(1, 'create', post_image={'title': 't'}, baseline_relationships=()),
                                    entry(2, 'relationship_add', relationship=rel)))
    assert_not_imported(receiver, value)


@pytest.mark.parametrize('effect', ['relationship_add', 'relationship_remove'])
def test_import_refuses_a_relationship_effect_without_a_relationship(receiver, effect):
    assert_not_imported(receiver, bundle('d', history=(
        entry(1, 'create', post_image={'title': 't'}, baseline_relationships=()), entry(2, effect))))


# --- conformance adapter -----------------------------------------------------

def test_adapter_create_passes_an_empty_identity_to_the_runtime(session):
    response = send(session, 'create', actor='writer', object_id='', type=shipped.WORK_ITEM,
                    initial_state={'title': 't'})
    assert response['outcome'] == 'SEMANTICALLY_INVALID'
    assert session._store.list_all() == []


def test_adapter_create_passes_an_empty_relationship_to_the_runtime(session):
    response = send(session, 'create', actor='writer', object_id='o-1', type=shipped.WORK_ITEM,
                    initial_state={'title': 't'}, relationships=[{'type': '', 'target': ''}])
    assert response['outcome'] == 'SEMANTICALLY_INVALID'
    assert session._store.list_all() == []
