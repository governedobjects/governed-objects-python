# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Mandate issuance and the delegation chain (AUTH-NARROW-001, DEL-NARROW-001,
DEL-CHAIN-001, DEL-EFFECT-001)."""
from datetime import timedelta

import pytest

from governed_objects.delegation.mandate import DelegatedMandate
from governed_objects.delegation.scope import MandateScope
from governed_objects.delegation.service import MandateValidationError
from governed_objects.delegation.validator import DelegationSpec, DelegationValidator
from governed_objects.domain.command import CreateObject, TransitionState
from governed_objects.domain.command_context import CommandContext
from governed_objects.domain.models import Actor, ActorType, GovernedObject
from governed_objects.relationships.canonical import canonical_relationship
from tests.fixtures.admission import canonical
from tests.fixtures.delegation import CAPS, DELEGATE, NOW, OWNER, WORKER, build, session

SIGNAL = frozenset({'signal.read', 'signal.finish'})


@pytest.fixture
def rt(tmp_path):
    runtime, _ = build(tmp_path / 'authority.db')
    yield runtime
    runtime._store.close()


def issue(runtime, mid='p', principal=OWNER, delegate=DELEGATE, caps=SIGNAL, **kw):
    return runtime.mandates.create_mandate(
        mandate_id=mid, principal=principal, delegate_actor_id=delegate.id, capabilities=caps, **kw)


def declaration(mid, principal, delegate, parent=None, caps=SIGNAL):
    relationships = [{'relation': 'delegated_by', 'target_id': principal.id},
                     {'relation': 'delegated_to', 'target_id': delegate.id}]
    if parent:
        relationships.append({'relation': 'derived_from', 'target_id': parent})
    return CreateObject(mid, 'DelegatedMandate', {
        'capabilities': sorted(caps), 'scope': {}, 'parent_mandate_id': parent,
    }, relationships=relationships)


def finish(runtime, mandate, requester=DELEGATE):
    return session(runtime, mandate, actor=requester, purpose=None).execute(
        TransitionState('a', 'finish'), expected_version=1)


def refused(runtime, command, requester, context=None):
    before = canonical(runtime)
    result = runtime.execute(command, actor=requester, command_context=context)
    assert result.decision == 'DENY'
    assert result.deny_reason == 'MANDATE_INVALID'
    assert canonical(runtime) == before
    return result


def set_capabilities(runtime, principal, caps):
    runtime._delegation.actor_source.__self__[principal.id] = principal.model_copy(
        update={'capabilities': sorted(caps)})


def test_actor_cannot_issue_a_mandate_in_another_principals_name(rt):
    creator = Actor(id=WORKER.id, type=ActorType.AGENT, capabilities=['mandate.create'])
    refused(rt, declaration('forged', OWNER, DELEGATE), creator)
    assert rt._store.get('forged') is None


def test_principal_issues_a_draft_and_activates_it(rt):
    assert rt.execute(declaration('p', OWNER, DELEGATE), actor=OWNER).decision == 'ALLOW'
    assert finish(rt, 'p').decision == 'DENY'
    assert rt.mandates.activate('p', actor=OWNER) is not None
    assert finish(rt, 'p').decision == 'ALLOW'


@pytest.mark.parametrize('parent', [None, 'other'])
def test_create_under_a_mandate_must_derive_from_that_mandate(rt, parent):
    caps = SIGNAL | {'mandate.create'}
    issue(rt, caps=caps)
    issue(rt, 'other', caps=caps)
    context = CommandContext(mandate_id='p', application_id='full')
    refused(rt, declaration('child', DELEGATE, WORKER, parent), DELEGATE, context)


def test_create_under_a_mandate_naming_it_as_parent_is_validated_against_it(rt):
    caps = SIGNAL | {'mandate.create'}
    issue(rt, caps=caps)
    context = CommandContext(mandate_id='p', application_id='full')
    refused(rt, declaration('wide', DELEGATE, WORKER, 'p', caps | {'mandate.revoke'}), DELEGATE, context)
    assert rt.execute(declaration('child', DELEGATE, WORKER, 'p'), actor=DELEGATE,
                      command_context=context).decision == 'ALLOW'


def test_child_cannot_attach_to_another_delegates_parent(rt):
    issue(rt)
    refused(rt, declaration('child', OWNER, WORKER, 'p'), OWNER)
    before = canonical(rt)
    with pytest.raises(MandateValidationError):
        issue(rt, 'child', delegate=WORKER, parent_mandate_id='p')
    assert canonical(rt) == before


def test_parents_delegate_may_attach_a_child(rt):
    issue(rt)
    issue(rt, 'child', principal=DELEGATE, delegate=WORKER, parent_mandate_id='p')
    assert finish(rt, 'child', WORKER).decision == 'ALLOW'


def test_stored_chain_with_broken_custody_authorizes_nothing(rt):
    """A chain already in the store is judged when evaluated, not only when issued."""
    issue(rt)
    rt._store.save(GovernedObject(id='stray', type='DelegatedMandate', type_version='1', state='active',
                                  data={'capabilities': sorted(SIGNAL), 'scope': {},
                                        'parent_mandate_id': 'p'}))
    rt._store.add(canonical_relationship('stray', 'delegated_by', OWNER.id))
    rt._store.add(canonical_relationship('stray', 'delegated_to', WORKER.id))
    assert finish(rt, 'stray', WORKER).decision == 'DENY'


def test_principal_losing_a_capability_ends_that_delegated_authority(rt):
    issue(rt)
    set_capabilities(rt, OWNER, CAPS - {'signal.finish'})
    before = canonical(rt)
    result = finish(rt, 'p')
    assert result.decision == 'DENY' and result.deny_reason == 'MANDATE_CAPABILITY_MISSING'
    assert canonical(rt) == before
    assert session(rt, purpose=None).read('a').decision == 'ALLOW'
    set_capabilities(rt, OWNER, CAPS)
    assert finish(rt, 'p').decision == 'ALLOW'


def test_root_principal_losing_a_capability_reaches_descendants(rt):
    issue(rt)
    issue(rt, 'child', principal=DELEGATE, delegate=WORKER, parent_mandate_id='p')
    set_capabilities(rt, OWNER, CAPS - {'signal.finish'})
    assert finish(rt, 'child', WORKER).decision == 'DENY'


def test_principal_losing_every_delegated_capability_makes_mandate_ineffective(rt):
    issue(rt)
    set_capabilities(rt, OWNER, CAPS - SIGNAL)
    assert session(rt, purpose=None).read('a').decision == 'DENY'


def _parent(**kw):
    values = dict(id='p', principal_id=OWNER.id, delegate_actor_id=DELEGATE.id, capabilities=SIGNAL)
    values.update(kw)
    return DelegatedMandate(**values)


def _validate(runtime, parent, *, principal=DELEGATE, **kw):
    values = dict(capabilities=SIGNAL, scope=MandateScope(), purposes=frozenset(),
                  valid_from=None, valid_until=None, parent_mandate_id=parent.id, mandate_id='c')
    values.update(kw)
    return DelegationValidator(runtime._store).validate(
        principal=principal, spec=DelegationSpec(**values), parent_mandate=parent)


def test_validator_rejects_a_child_whose_principal_is_not_the_parents_delegate(rt):
    assert _validate(rt, _parent()).valid
    assert not _validate(rt, _parent(), principal=WORKER).valid


@pytest.mark.parametrize('bound', [
    {'object_ids': frozenset({'a'})}, {'object_types': frozenset({'Signal'})},
])
def test_validator_rejects_an_empty_child_scope_under_a_scoped_parent(rt, bound):
    parent = _parent(scope=MandateScope(**bound))
    result = _validate(rt, parent)
    assert not result.valid and 'SCOPE_EXPANSION' in result.violations
    assert _validate(rt, parent, scope=MandateScope(**bound)).valid


def test_validator_rejects_an_unbounded_child_under_a_time_bounded_parent(rt):
    until = NOW + timedelta(hours=1)
    parent = _parent(valid_until=until)
    result = _validate(rt, parent)
    assert not result.valid and 'TIME_EXPANSION' in result.violations
    assert _validate(rt, parent, valid_until=until).valid


def test_revoke_requires_an_explicit_actor(rt):
    class Registry:
        def resolve(self, identity):
            return OWNER

    issue(rt)
    rt.mandates._actors = Registry()
    before = canonical(rt)
    with pytest.raises(TypeError):
        rt.mandates.revoke('p')
    assert canonical(rt) == before
    assert rt.mandates.revoke('p', actor=None) is None
    assert canonical(rt) == before
    assert rt.mandates.revoke('p', actor=OWNER) is not None
    assert rt.accepted_history('p')[-1].actor_id == OWNER.id
