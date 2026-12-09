# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Delegation never lifts a constraint on any principal in the chain
(DEL-NARROW-001)."""
import pytest

from governed_objects.domain.command import AddRelationship, CreateObject, RemoveRelationship, TransitionState
from governed_objects.domain.command_context import CommandContext
from governed_objects.policy.context import AuthorizationContext
from tests.fixtures.delegation import (
    CAPS, DELEGATE, OWNER, WORKER, build, recorded_denials, session, snapshot,
)

ALL = CAPS
CHAIN = (('g', OWNER, DELEGATE, None), ('p', DELEGATE, WORKER, 'g'), ('child', WORKER, DELEGATE, 'p'))


@pytest.fixture
def rt(tmp_path):
    runtime, _ = build(tmp_path / 'constraints.db')
    for mid, principal, delegate, parent in CHAIN:
        # Three levels is deeper than the service issues, so declare directly.
        relationships = [{'relation': 'delegated_by', 'target_id': principal.id},
                         {'relation': 'delegated_to', 'target_id': delegate.id}]
        if parent:
            relationships.append({'relation': 'derived_from', 'target_id': parent})
        assert runtime.execute(CreateObject(mid, 'DelegatedMandate', {
            'capabilities': sorted(ALL), 'parent_mandate_id': parent}, relationships=relationships),
            actor=principal).decision == 'ALLOW'
        assert runtime.execute(TransitionState(mid, 'activate'), actor=principal).decision == 'ALLOW'
    assert runtime.execute(AddRelationship('a', 'near', 'b'), actor=OWNER).decision == 'ALLOW'
    yield runtime
    runtime._store.close()


def constrain(runtime, principal, handler=None, name='limit'):
    runtime._delegation.actor_source.__self__[principal.id] = principal.model_copy(
        update={'constraints': [name]})
    if handler is not None:
        runtime._policy._constraint_handlers[name] = handler


def never(actor, action, obj, type_def):
    return False


# The leaf's delegate and the principal whose constraint the request must meet.
CASES = [('g', DELEGATE, OWNER), ('p', WORKER, OWNER), ('p', WORKER, DELEGATE),
         ('child', DELEGATE, OWNER), ('child', DELEGATE, WORKER)]
COMMANDS = {
    'transition': lambda: TransitionState('a', 'finish'),
    'create': lambda: CreateObject('new', 'Signal', {'payload': 'n'}),
    'add': lambda: AddRelationship('a', 'near', 'c'),
    'remove': lambda: RemoveRelationship('a', 'near', 'b'),
}


@pytest.mark.parametrize('mandate,requester,principal', CASES)
@pytest.mark.parametrize('name', sorted(COMMANDS))
@pytest.mark.parametrize('handler', [never, None, lambda *a: 'yes'], ids=['refusing', 'missing', 'not-true'])
def test_every_principals_constraint_applies_to_commands(rt, mandate, requester, principal, name, handler):
    constrain(rt, principal, handler)
    before = snapshot(rt)
    command = COMMANDS[name]()
    result = session(rt, mandate, actor=requester, purpose=None).execute(command)
    assert (result.decision, result.outcome_category) == ('DENY', 'AUTHORIZATION_DENIED'), result.reason
    if name == 'create':
        assert result.deny_reason == 'CONSTRAINT_VIOLATION', result.reason
    else:
        # The constraint also refuses the read, so the requester gets the one
        # answer a non-reader gets; the audit trail keeps the cause.
        assert result.deny_reason == 'READ_NOT_AUTHORIZED', result.reason
        assert recorded_denials(rt, 'a', command.action)[-1:] == ['CONSTRAINT_VIOLATION']
    assert snapshot(rt) == before


@pytest.mark.parametrize('mandate,requester,principal', CASES)
def test_every_principals_constraint_applies_to_reads_and_queries(rt, mandate, requester, principal):
    constrain(rt, principal, never)
    bound = session(rt, mandate, actor=requester, purpose=None)
    assert bound.read('a').decision == 'DENY'
    assert bound.query(object_type='Signal') == []
    assert bound.traverse('a') == []
    auth = AuthorizationContext(mandate_id=mandate)
    assert rt.related(requester, 'a', auth=auth) == []
    assert bound.history('a') == []


def test_a_handler_is_asked_about_the_principal_that_carries_the_constraint(rt):
    asked = []

    def record(actor, action, obj, type_def):
        asked.append((actor.id, action))
        return True

    constrain(rt, OWNER, record)
    assert session(rt, 'child', purpose=None).execute(TransitionState('a', 'finish')).decision == 'ALLOW'
    assert ('owner', 'finish') in asked


def test_a_constraint_blocks_only_what_its_handler_refuses(rt):
    constrain(rt, OWNER, lambda actor, action, obj, type_def: action != 'finish')
    bound = session(rt, 'g', purpose=None)
    assert bound.execute(TransitionState('a', 'finish')).deny_reason == 'CONSTRAINT_VIOLATION'
    assert bound.read('a').decision == 'ALLOW'


def test_a_principal_outside_the_chain_does_not_constrain_it(rt):
    constrain(rt, WORKER, never)
    assert session(rt, 'g', purpose=None).execute(TransitionState('a', 'finish')).decision == 'ALLOW'


def test_a_write_only_requester_still_gets_no_content_when_reads_are_constrained(rt):
    constrain(rt, OWNER, lambda actor, action, obj, type_def: action != 'read')
    result = session(rt, 'g', purpose=None).execute(TransitionState('a', 'finish'))
    assert result.decision == 'ALLOW' and not result.data and result.events == []
