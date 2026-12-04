# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""A create command governs only the new object: its own relationships
(REL-OWNER-001, REL-ACCEPT-001) and its type's default initial state."""
import pytest

from governed_objects.domain.command import CreateObject, TransitionState
from governed_objects.domain.command_context import CommandContext
from tests.fixtures.admission import (
    NOTE, NOTETAKER, OWNER, RECORD, SECRET, actor, canonical, ledger_runtime,
)
from tests.fixtures.delegation import (
    DELEGATE, OWNER as PRINCIPAL, build, session,
)


@pytest.fixture
def rt(tmp_path):
    runtime = ledger_runtime(tmp_path / 'admission.db')
    assert runtime.execute(CreateObject('ledger-1', RECORD, {'label': 'a', 'secret': SECRET}),
                           actor=OWNER).decision == 'ALLOW'
    yield runtime
    runtime._store.close()


def _refused(runtime, command, requester, deny_reason):
    before = canonical(runtime)
    result = runtime.execute(command, actor=requester)
    assert result.decision == 'DENY'
    assert result.outcome_category == 'SEMANTICALLY_INVALID'
    assert result.deny_reason == deny_reason
    assert canonical(runtime) == before
    assert runtime._store.get(command.object_id) is None
    assert runtime.canonical_relationships(command.object_id) == []
    return result


@pytest.mark.parametrize('source', ['ledger-1', 'absent-object', '', None])
def test_create_cannot_assert_a_relationship_for_another_source(rt, source):
    command = CreateObject('note-1', NOTE, {'label': 'n'}, relationships=[
        {'source_id': source, 'relation': 'belongs_to', 'target_id': 'group-a'}])
    if source is None:
        # An explicit null is not an identity; it must not be accepted either.
        before = canonical(rt)
        result = rt.execute(command, actor=NOTETAKER)
        assert result.decision == 'DENY' and canonical(rt) == before
        return
    _refused(rt, command, NOTETAKER, 'RELATIONSHIP_INVALID')


def test_one_foreign_source_refuses_the_whole_create(rt):
    _refused(rt, CreateObject('note-1', NOTE, {'label': 'n'}, relationships=[
        {'relation': 'cites', 'target_id': 'x'},
        {'source_id': 'ledger-1', 'relation': 'belongs_to', 'target_id': 'group-a'},
    ]), NOTETAKER, 'RELATIONSHIP_INVALID')


def test_create_refuses_duplicate_triples(rt):
    _refused(rt, CreateObject('note-1', NOTE, {'label': 'n'}, relationships=[
        {'relation': 'cites', 'target_id': 'x'},
        {'source_id': 'note-1', 'relation': 'cites', 'target_id': 'x', 'target_type': 'Other'},
    ]), NOTETAKER, 'RELATIONSHIP_INVALID')


def test_create_accepts_its_own_relationships(rt):
    result = rt.execute(CreateObject('note-1', NOTE, {'label': 'n'}, relationships=[
        {'relation': 'cites', 'target_id': 'x'},
        {'source_id': 'note-1', 'relation': 'cites', 'target_id': 'y'},
    ]), actor=NOTETAKER)
    assert result.decision == 'ALLOW'
    assert {(r.source_id, r.target_id) for r in rt.canonical_relationships('note-1')} == {
        ('note-1', 'x'), ('note-1', 'y')}


def test_create_elsewhere_cannot_break_an_existing_mandate(tmp_path):
    runtime, _ = build(tmp_path / 'mandate.db')
    runtime.mandates.create_mandate(
        mandate_id='p', principal=PRINCIPAL, delegate_actor_id=DELEGATE.id,
        capabilities=frozenset({'signal.read', 'signal.finish'}))
    before = canonical(runtime)
    result = runtime.execute(CreateObject('d', 'Signal', {'payload': 'd'}, relationships=[
        {'source_id': 'p', 'relation': 'delegated_by', 'target_id': DELEGATE.id}]), actor=DELEGATE)
    assert result.decision == 'DENY' and result.deny_reason == 'RELATIONSHIP_INVALID'
    assert canonical(runtime) == before
    assert session(runtime, purpose=None).execute(TransitionState('a', 'finish'), expected_version=1).decision == 'ALLOW'
    runtime._store.close()


# --- initial state --------------------------------------------------------------------


@pytest.mark.parametrize('state', ['submitted', 'approved', 'undeclared-state', ''])
def test_create_cannot_choose_a_non_default_state(rt, state):
    creator = actor('creator', 'ledger.create')
    _refused(rt, CreateObject('ledger-2', RECORD, {'label': 'b', 'secret': 's'}, state=state),
             creator, 'STATE_INVALID')


@pytest.mark.parametrize('state', [None, 'drafting'])
def test_create_starts_in_the_default_state(rt, state):
    result = rt.execute(CreateObject('ledger-2', RECORD, {'label': 'b', 'secret': 's'}, state=state),
                        actor=OWNER)
    assert result.decision == 'ALLOW' and rt._store.get('ledger-2').state == 'drafting'


def test_initial_state_is_not_reported_to_an_unauthorized_creator(rt):
    result = rt.execute(CreateObject('ledger-2', RECORD, {'label': 'b', 'secret': 's'}, state='approved'),
                        actor=actor('nobody'))
    assert result.outcome_category == 'AUTHORIZATION_DENIED'


@pytest.mark.parametrize('state', ['active', 'revoked'])
def test_mandate_cannot_be_created_active_or_revoked(tmp_path, state):
    runtime, _ = build(tmp_path / 'mandate.db')
    before = canonical(runtime)
    result = runtime.execute(CreateObject(
        'p', 'DelegatedMandate', {'capabilities': ['signal.read'], 'scope': {}}, state=state,
        relationships=[{'relation': 'delegated_by', 'target_id': PRINCIPAL.id},
                       {'relation': 'delegated_to', 'target_id': DELEGATE.id}],
    ), actor=PRINCIPAL, command_context=CommandContext())
    assert result.decision == 'DENY' and result.deny_reason == 'STATE_INVALID'
    assert canonical(runtime) == before
    runtime._store.close()
