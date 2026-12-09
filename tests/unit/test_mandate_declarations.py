# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""A child declares every bound its parent declares, scope edges stay in step
with scope data, and a scoped mandate can still issue a narrower child."""
from datetime import timedelta

import pytest

from governed_objects.delegation.mandate import DelegatedMandate
from governed_objects.delegation.scope import MandateScope, RelationshipConstraint
from governed_objects.delegation.service import MandateValidationError
from governed_objects.delegation.validator import DelegationSpec, DelegationValidator
from governed_objects.domain.command import AddRelationship, CreateObject, RemoveRelationship, TransitionState
from governed_objects.domain.command_context import CommandContext
from tests.fixtures.delegation import DELEGATE, NOW, OWNER, WORKER, build, session, snapshot

CAPS = frozenset({'signal.read', 'mandate.create'})
BOUNDS = {'purposes': frozenset({'audit'}), 'valid_from': NOW - timedelta(hours=1),
          'valid_until': NOW + timedelta(hours=2)}


@pytest.fixture
def rt(tmp_path):
    runtime, _ = build(tmp_path / 'declarations.db')
    yield runtime
    runtime._store.close()


def issue(runtime, mid='p', principal=OWNER, delegate=DELEGATE, caps=CAPS, **kw):
    return runtime.mandates.create_mandate(mandate_id=mid, principal=principal, delegate_actor_id=delegate.id,
                                           capabilities=caps, **kw)


def child(mid='kid', parent='p', scope=None, principal=DELEGATE, delegate=WORKER, targets=None, **data):
    scope = scope or {}
    if targets is None:
        targets = [*scope.get('object_ids', []),
                   *(c['target_id'] for c in scope.get('relationship_constraints', []))]
    values = {'capabilities': ['signal.read'], 'parent_mandate_id': parent, 'scope': scope, **data}
    relationships = [{'relation': 'delegated_by', 'target_id': principal.id},
                     {'relation': 'delegated_to', 'target_id': delegate.id},
                     {'relation': 'derived_from', 'target_id': parent},
                     *({'relation': 'scoped_to', 'target_id': t} for t in targets)]
    return CreateObject(mid, 'DelegatedMandate', values, relationships=relationships)


# --- a child may not omit a bound --------------------------------------------

@pytest.mark.parametrize('omitted,violation', [('purposes', 'PURPOSE_EXPANSION'),
                                               ('valid_from', 'TIME_EXPANSION')])
def test_validator_refuses_a_child_that_omits_a_bound(rt, omitted, violation):
    parent = DelegatedMandate(id='p', principal_id=OWNER.id, delegate_actor_id=DELEGATE.id,
                              capabilities=CAPS, **BOUNDS)
    values = dict(BOUNDS)
    values[omitted] = frozenset() if omitted == 'purposes' else None
    result = DelegationValidator(rt._store).validate(
        principal=DELEGATE, parent_mandate=parent,
        spec=DelegationSpec(CAPS, MandateScope(), values['purposes'], values['valid_from'],
                            values['valid_until'], 'p', 'c'))
    assert not result.valid and [v.value for v in result.violations] == [violation]


@pytest.mark.parametrize('omitted', ['purposes', 'valid_from'])
def test_service_and_command_refuse_a_child_that_omits_a_bound(rt, omitted):
    issue(rt, **BOUNDS)
    values = {k: v for k, v in BOUNDS.items() if k != omitted}
    before = snapshot(rt)
    with pytest.raises(MandateValidationError):
        issue(rt, 'kid', DELEGATE, WORKER, parent_mandate_id='p', **values)
    data = {k: sorted(v) if k == 'purposes' else v.isoformat() for k, v in values.items()}
    assert rt.execute(child(**data), actor=DELEGATE).deny_reason == 'MANDATE_INVALID'
    assert snapshot(rt) == before


def test_a_child_declaring_every_bound_is_issued(rt):
    issue(rt, **BOUNDS)
    issue(rt, 'kid', DELEGATE, WORKER, parent_mandate_id='p', **BOUNDS)


# --- scope edges and scope data ----------------------------------------------

SCOPES = {
    'object': MandateScope(object_ids=frozenset({'a'})),
    'constraint': MandateScope(relationship_constraints=(RelationshipConstraint('near', 'a'),)),
    'object-and-type': MandateScope(object_ids=frozenset({'a'}), object_types=frozenset({'Other'})),
}


@pytest.mark.parametrize('name', sorted(SCOPES))
@pytest.mark.parametrize('auto', [True, False], ids=['active', 'draft'])
def test_the_last_scope_edge_cannot_be_removed(rt, name, auto):
    issue(rt, scope=SCOPES[name], auto_activate=auto)
    before = snapshot(rt)
    result = rt.execute(RemoveRelationship('p', 'scoped_to', 'a'), actor=OWNER)
    assert result.deny_reason == 'MANDATE_INVALID' or result.deny_reason == 'RELATIONSHIP_INVALID'
    assert snapshot(rt) == before


def test_one_of_two_scope_edges_cannot_be_removed(rt):
    issue(rt, scope=MandateScope(object_ids=frozenset({'a', 'b'})))
    before = snapshot(rt)
    assert rt.execute(RemoveRelationship('p', 'scoped_to', 'a'), actor=OWNER).decision == 'DENY'
    assert snapshot(rt) == before


def test_a_scope_declared_only_in_data_is_refused_at_creation(rt):
    issue(rt)
    refused = rt.execute(child(scope={'object_ids': ['a']}, targets=[]), actor=DELEGATE)
    assert (refused.decision, refused.deny_reason) == ('DENY', 'RELATIONSHIP_INVALID')
    assert rt._store.get('kid') is None


def test_a_scope_already_stored_only_in_data_still_resolves(rt):
    issue(rt)
    assert rt.execute(child(scope={'object_ids': ['a']}, targets=['a']), actor=DELEGATE).decision == 'ALLOW'
    # As an earlier release could have stored it.
    rt._store.remove('kid', 'scoped_to', 'a')
    assert rt.mandate_resolver.resolve('kid').scope.object_ids == {'a'}
    assert rt.execute(AddRelationship('kid', 'note', 'x'), actor=DELEGATE).decision == 'ALLOW'


# --- sub-delegation under a scoped acting mandate ----------------------------

SCOPED = MandateScope(object_ids=frozenset({'a', 'b'}), object_types=frozenset({'Other'}))


def under(runtime, command, mandate='p', requester=DELEGATE):
    return runtime.execute(command, actor=requester, command_context=CommandContext(mandate_id=mandate))


@pytest.mark.parametrize('scope', [
    {'object_ids': ['a']}, {'object_ids': ['a', 'b']}, {'object_types': ['Other']}, {'object_ids': ['c']},
], ids=repr)
def test_a_narrower_child_is_created_under_a_scoped_mandate(rt, scope):
    issue(rt, scope=SCOPED)
    result = under(rt, child(scope=scope))
    assert result.decision == 'ALLOW', result.reason
    assert rt.execute(TransitionState('kid', 'activate'), actor=DELEGATE).decision == 'ALLOW'


def test_through_a_bound_session(rt):
    issue(rt, scope=SCOPED)
    bound = session(rt, 'p', purpose=None)
    assert bound.execute(child(scope={'object_ids': ['a']})).decision == 'ALLOW'


@pytest.mark.parametrize('scope', [
    {}, {'object_ids': ['missing']}, {'object_types': ['Signal']}, {'object_ids': ['a', 'missing']},
    {'relationship_constraints': [{'relation': 'near', 'target_id': 'a'}]},
], ids=repr)
def test_a_wider_child_is_refused_under_a_scoped_mandate(rt, scope):
    issue(rt, scope=SCOPED)
    before = snapshot(rt)
    result = under(rt, child(scope=scope))
    assert result.decision == 'DENY' and result.deny_reason == 'MANDATE_SCOPE_MISMATCH'
    assert snapshot(rt) == before


@pytest.mark.parametrize('level', ['a', 'b'])
def test_the_child_must_fit_every_scope_above_it(rt, level):
    issue(rt, scope=SCOPED)
    assert under(rt, child('mid', delegate=WORKER, scope={'object_ids': ['a']},
                           capabilities=sorted(CAPS))).decision == 'ALLOW'
    assert rt.execute(TransitionState('mid', 'activate'), actor=DELEGATE).decision == 'ALLOW'
    result = under(rt, child('leaf', 'mid', {'object_ids': [level]}, principal=WORKER, delegate=DELEGATE),
                   'mid', WORKER)
    assert result.decision == ('ALLOW' if level == 'a' else 'DENY')


def test_a_child_naming_another_parent_is_refused(rt):
    issue(rt, scope=SCOPED)
    issue(rt, 'other')
    before = snapshot(rt)
    assert under(rt, child(parent='other', scope={'object_ids': ['a']})).decision == 'DENY'
    assert snapshot(rt) == before


@pytest.mark.parametrize('command', [
    CreateObject('n', 'Signal', {'payload': 'n'}),
    CreateObject('n', 'DelegatedMandate', {'capabilities': ['signal.read'], 'scope': 'a'}),
    CreateObject('n', 'DelegatedMandate', {'capabilities': ['signal.read'], 'scope': {'object_ids': ['a']}}),
], ids=['other-type', 'malformed-scope', 'no-principal'])
def test_other_creates_stay_outside_a_scoped_mandate(rt, command):
    issue(rt, scope=SCOPED, caps=CAPS | {'mandate.read'})
    before = snapshot(rt)
    assert under(rt, command).deny_reason == 'MANDATE_SCOPE_MISMATCH'
    assert snapshot(rt) == before


def test_the_mandate_must_still_grant_creation(rt):
    issue(rt, scope=SCOPED, caps=frozenset({'signal.read'}))
    assert under(rt, child(scope={'object_ids': ['a']})).deny_reason == 'MANDATE_CAPABILITY_MISSING'
