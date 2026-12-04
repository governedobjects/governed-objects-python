# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Only a mandate's principal puts it into force, on every path that could."""
import pytest

from governed_objects.domain.command import Command, CreateObject, TransitionState
from governed_objects.domain.command_context import CommandContext
from tests.fixtures.delegation import CAPS, DELEGATE, OWNER, WORKER, build, session, snapshot

SIGNAL = frozenset({'signal.read', 'signal.finish'})


@pytest.fixture
def rt(tmp_path):
    runtime, _ = build(tmp_path / 'activation.db')
    runtime.mandates.create_mandate(mandate_id='m', principal=OWNER, delegate_actor_id=DELEGATE.id,
                                    capabilities=SIGNAL, auto_activate=False)
    yield runtime
    runtime._store.close()


@pytest.mark.parametrize('requester', [DELEGATE, WORKER], ids=lambda a: a.id)
@pytest.mark.parametrize('command', [TransitionState('m', 'activate'), Command('activate', 'm')],
                         ids=['transition', 'command'])
@pytest.mark.parametrize('key', [None, 'key-1'])
def test_only_the_principal_activates_by_command(rt, requester, command, key):
    before = snapshot(rt)
    result = rt.execute(command, actor=requester, command_context=CommandContext(idempotency_key=key))
    assert result.decision == 'DENY' and result.deny_reason == 'MANDATE_INVALID'
    assert snapshot(rt) == before
    assert session(rt, 'm', purpose=None).execute(
        TransitionState('a', 'finish'), expected_version=1).decision == 'DENY'


@pytest.mark.parametrize('requester', [DELEGATE, WORKER], ids=lambda a: a.id)
def test_only_the_principal_activates_through_the_service(rt, requester):
    before = snapshot(rt)
    assert rt.mandates.activate('m', actor=requester) is None
    assert snapshot(rt) == before


def test_acting_under_a_mandate_does_not_activate_the_principals_draft(rt):
    rt.mandates.create_mandate(mandate_id='admin', principal=OWNER, delegate_actor_id=DELEGATE.id,
                               capabilities=frozenset({'mandate.activate'}))
    before = snapshot(rt)
    result = session(rt, 'admin', purpose=None).execute(TransitionState('m', 'activate'))
    assert result.decision == 'DENY'
    assert snapshot(rt) == before


def test_principal_activates(rt):
    assert rt.mandates.activate('m', actor=OWNER) is not None
    assert rt._store.get('m').state == 'active'


def test_a_child_is_activated_by_its_own_principal_not_the_root(rt):
    assert rt.mandates.activate('m', actor=OWNER) is not None
    rt.mandates.create_mandate(mandate_id='child', principal=DELEGATE, delegate_actor_id=WORKER.id,
                               capabilities=SIGNAL, parent_mandate_id='m', auto_activate=False)
    before = snapshot(rt)
    for requester in (OWNER, WORKER):
        assert rt.mandates.activate('child', actor=requester) is None
    assert snapshot(rt) == before
    assert rt.mandates.activate('child', actor=DELEGATE) is not None


@pytest.mark.parametrize('requester', [DELEGATE, OWNER], ids=lambda a: a.id)
def test_a_mandate_cannot_be_created_active(rt, requester):
    result = rt.execute(CreateObject('n', 'DelegatedMandate', {'capabilities': sorted(SIGNAL)},
        state='active', relationships=[{'relation': 'delegated_by', 'target_id': requester.id},
                                       {'relation': 'delegated_to', 'target_id': DELEGATE.id}]),
        actor=requester)
    assert result.decision == 'DENY' and rt._store.get('n') is None
