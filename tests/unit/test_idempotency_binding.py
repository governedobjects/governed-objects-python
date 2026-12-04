# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""A stored receipt answers only the request that produced it."""
import json

import pytest

from governed_objects.applications.registry import ApplicationDefinition
from governed_objects.domain.command import Command, CreateObject, TransitionState
from governed_objects.domain.command_context import CommandContext
from tests.fixtures.admission import (
    LABEL, OWNER, RECORD, SECRET, actor, canonical, ledger_runtime,
)

OTHER = actor('other', 'ledger.write')


@pytest.fixture
def rt(tmp_path):
    runtime = ledger_runtime(tmp_path / 'keys.db')
    runtime._applications.register(ApplicationDefinition(
        'app', 'app', capabilities=frozenset(OWNER.capabilities)))
    assert runtime.execute(CreateObject('ledger-1', RECORD, {'label': LABEL, 'secret': SECRET}),
                           actor=OWNER).decision == 'ALLOW'
    yield runtime
    runtime._store.close()


def run(runtime, command, requester=OWNER, **context):
    context.setdefault('idempotency_key', 'key-1')
    return runtime.execute(command, actor=requester, command_context=CommandContext(**context))


TOUCH = Command('touch', 'ledger-1', payload={'note': 'first'})


def test_same_request_returns_the_original_receipt_once(rt):
    first = run(rt, TOUCH)
    before = canonical(rt)
    again = run(rt, TOUCH)
    assert first.decision == again.decision == 'ALLOW'
    assert again.object_version == first.object_version == 2
    assert again.data == first.data
    assert canonical(rt) == before


def test_another_actors_key_is_a_new_key(rt):
    assert run(rt, TOUCH).object_version == 2
    result = run(rt, TOUCH, OTHER)
    assert result.decision == 'ALLOW' and result.object_version == 3
    assert SECRET not in result.model_dump_json()


def test_another_actors_key_reveals_nothing(rt):
    assert run(rt, TransitionState('ledger-1', 'submit')).decision == 'ALLOW'
    result = run(rt, TOUCH, OTHER)
    assert result.decision == 'DENY'
    serialized = result.model_dump_json()
    assert SECRET not in serialized and 'submitted' not in serialized
    assert result.object_version is None


@pytest.mark.parametrize('command,context', [
    (TransitionState('ledger-1', 'submit'), {}),
    (Command('touch', 'ledger-1', payload={'note': 'second'}), {}),
    (Command('touch', 'ledger-1'), {}),
    (TOUCH, {'application_id': 'app'}),
    (TOUCH, {'purpose': 'audit'}),
])
def test_reusing_a_key_for_a_different_request_is_invalid(rt, command, context):
    assert run(rt, TOUCH).decision == 'ALLOW'
    before = canonical(rt)
    result = run(rt, command, **context)
    assert result.decision == 'DENY'
    assert result.outcome_category == 'SEMANTICALLY_INVALID'
    assert result.deny_reason == 'IDEMPOTENCY_KEY_REUSED'
    assert result.data == {}
    assert canonical(rt) == before


def test_payload_hash_ignores_mapping_order(rt):
    first = run(rt, Command('touch', 'ledger-1', payload={'a': 1, 'b': 2}))
    again = run(rt, Command('touch', 'ledger-1', payload={'b': 2, 'a': 1}))
    assert again.decision == 'ALLOW' and again.object_version == first.object_version == 2


def test_payload_without_a_canonical_form_cannot_carry_a_key(rt):
    before = canonical(rt)
    result = run(rt, Command('touch', 'ledger-1', payload={'when': object()}))
    assert result.decision == 'DENY' and result.outcome_category == 'SEMANTICALLY_INVALID'
    assert canonical(rt) == before


def test_replayed_receipt_is_shaped_for_the_current_caller(rt):
    assert run(rt, TOUCH).data['secret'] == SECRET
    narrowed = actor(OWNER.id, 'ledger.write')
    again = run(rt, TOUCH, narrowed)
    assert again.decision == 'ALLOW' and again.object_version == 2
    assert again.data == {} and again.previous_state is None and again.new_state is None
    assert SECRET not in again.model_dump_json()
    partial = actor(OWNER.id, 'ledger.read', 'ledger.write')
    assert run(rt, TOUCH, partial).data == {'label': LABEL}


def test_receipt_and_change_commit_together(rt, monkeypatch):
    def crash(*args, **kwargs):
        raise RuntimeError('injected crash before the receipt is written')

    before = canonical(rt)
    with monkeypatch.context() as patch:
        patch.setattr(rt._idempotency, 'put', crash)
        with pytest.raises(RuntimeError, match='injected'):
            run(rt, TOUCH)
    assert canonical(rt) == before
    assert run(rt, TOUCH).object_version == run(rt, TOUCH).object_version
    assert len(rt.accepted_history('ledger-1')) == 2


def test_receipts_written_without_bindings_are_never_replayed(tmp_path):
    path = tmp_path / 'old.db'
    runtime = ledger_runtime(path)
    assert runtime.execute(CreateObject('ledger-1', RECORD, {'label': LABEL, 'secret': SECRET}),
                           actor=OWNER).decision == 'ALLOW'
    conn = runtime._store._conn
    # The table an earlier release wrote: keyed by object and key only.
    conn.execute('CREATE TABLE IF NOT EXISTS command_attempts (command_id TEXT NOT NULL, '
                 'object_id TEXT NOT NULL, idempotency_key TEXT NOT NULL, correlation_id TEXT, '
                 'status TEXT NOT NULL, provider_outcome TEXT, result_json TEXT, created_at TEXT NOT NULL, '
                 'updated_at TEXT NOT NULL, PRIMARY KEY (object_id, idempotency_key))')
    conn.execute('INSERT INTO command_attempts VALUES (?, ?, ?, NULL, ?, NULL, ?, ?, ?)', (
        'c', 'ledger-1', 'key-1', 'succeeded',
        json.dumps({'decision': 'ALLOW', 'action': 'touch', 'object_id': 'ledger-1',
                    'object_version': 41, 'data': {'secret': 'stale-cached-value'}}),
        'then', 'then'))
    conn.commit()
    runtime._store.close()
    reopened = ledger_runtime(path)
    result = run(reopened, TOUCH)
    assert result.object_version == 2 and result.data['secret'] == SECRET
    assert run(reopened, TOUCH).object_version == 2
    reopened._store.close()
