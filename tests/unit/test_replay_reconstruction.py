# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Replay reconstructs from Canonical History or refuses; the shipped
conformance adapter claims only what it exercises."""
import json
import sys
from pathlib import Path

import pytest

from governed_objects.domain.command import CreateObject
from governed_objects.events.replay import EventReplayer, ReplayRefused
from governed_objects.types.extensions import TypeExtensionRegistry
from tests.fixtures.admission import NOTE, actor, ledger_runtime

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'conformance-adapter'))
import adapter as shipped  # noqa: E402

WORK_ITEM, RECORD = shipped.WORK_ITEM, shipped.RECORD

FIXTURES = {
    'actors': {
        'writer': ['read', 'create', 'update', 'transition', 'add_relationship', 'remove_relationship'],
        'updater': ['read', 'update'],
        'linker': ['read', 'add_relationship'],
        'unlinker': ['read', 'remove_relationship'],
        'restorer': ['import'],
    },
    'types': {
        WORK_ITEM: {
            'version': '1', 'fields': {'title': 'string', 'status': 'lifecycle'},
            'required_on_create': ['title'],
            'lifecycle': {'field': 'status', 'initial': 'draft', 'states': ['draft', 'active'],
                          'transitions': [['draft', 'active']]},
            'create_defaults': {'status': 'draft'},
            'actions': {'update': {'kind': 'state'},
                        'activate': {'kind': 'lifecycle', 'from': ['draft'], 'to': 'active'}},
        },
        RECORD: {
            'version': '1', 'fields': {'title': 'string', 'status': 'lifecycle'},
            'lifecycle': {'field': 'status', 'states': ['draft', 'active'],
                          'transitions': [['draft', 'active']]},
            'relationship_types': ['owned_by'],
            'actions': {'update': {'kind': 'state'},
                        'activate': {'kind': 'lifecycle', 'from': ['draft'], 'to': 'active'}},
        },
    },
}


def test_replay_without_a_reducer_is_refused(tmp_path):
    runtime = ledger_runtime(tmp_path / 'none.db')
    assert runtime.execute(CreateObject('n', NOTE, {'label': 'x'}),
                           actor=actor('w', 'note.create')).decision == 'ALLOW'
    before = runtime._store.get('n')
    replayer = EventReplayer(runtime._store, TypeExtensionRegistry(), runtime._types)
    with pytest.raises(ReplayRefused):
        replayer.reconstruct('n')
    with pytest.raises(ReplayRefused):
        runtime.replay('n')
    assert runtime._store.get('n') == before
    runtime._store.close()


@pytest.fixture
def session():
    value = shipped.AdapterSession()
    value.define_fixture_types({'fixtures': FIXTURES, 'fixtures_sha256': 'test'})
    yield value
    value._close_store()
    value._tmpdir.cleanup()


def send(session, op, **request):
    response = session.handle({'op': op, **request})
    assert response['ok'], response
    return response


def corrupt_snapshot(session, object_id):
    conn = session._store._conn
    conn.execute('UPDATE objects SET data_json = ?, state = ? WHERE id = ?',
                 (json.dumps({'title': 'corrupted'}), 'draft', object_id))
    conn.execute('DELETE FROM relationships WHERE source_id = ?', (object_id,))
    conn.commit()


@pytest.mark.parametrize('kind', [WORK_ITEM, RECORD])
def test_adapter_replay_rebuilds_a_corrupted_snapshot_from_history(session, kind):
    initial = {'title': 'first'}
    for op, request in [
        ('create', {'type': kind, 'initial_state': initial,
                    'relationships': [{'type': 'owned_by', 'target': 'party'}]}),
        ('mutate', {'type': kind, 'changes': {'title': 'updated'}}),
        ('add_relationship', {'relationship': {'type': 'owned_by', 'target': 'second'}}),
        ('transition', {'type': kind, 'to': 'active'}),
        ('remove_relationship', {'relationship': {'type': 'owned_by', 'target': 'party'}}),
    ]:
        assert send(session, op, actor='writer', object_id='o-1', **request)['outcome'] == 'ACCEPTED'
    expected = send(session, 'semantic_view', object_id='o-1')['semantic_view']
    corrupt_snapshot(session, 'o-1')
    replayed = send(session, 'replay', object_id='o-1')
    assert replayed['outcome'] == 'ACCEPTED'
    view = replayed['semantic_view']
    assert view['accepted_state'] == {'title': 'updated', 'status': 'active'}
    for name in ('accepted_state', 'object_version', 'relationships'):
        assert view[name] == expected[name]


def test_adapter_claims_replay_only_for_types_with_a_reducer(session):
    claimed = send(session, 'capabilities')['capabilities']
    assert claimed['replay'] is True
    assert sorted(claimed['replay_types']) == sorted(
        fixture for fixture, kind in session._kind_of.items()
        if session._runtime._extensions.reducer_for(kind) is not None)


@pytest.mark.parametrize('name,allowed', [
    ('updater', 'mutate'), ('linker', 'add_relationship'), ('unlinker', 'remove_relationship'),
])
def test_adapter_keeps_the_three_mutation_permissions_apart(session, name, allowed):
    send(session, 'create', actor='writer', object_id='o-1', type=WORK_ITEM,
         initial_state={'title': 'first'}, relationships=[{'type': 'owned_by', 'target': 'party'}])
    requests = {
        'mutate': {'type': WORK_ITEM, 'changes': {'title': 'changed'}},
        'add_relationship': {'relationship': {'type': 'owned_by', 'target': 'second'}},
        'remove_relationship': {'relationship': {'type': 'owned_by', 'target': 'party'}},
    }
    for op, request in requests.items():
        outcome = send(session, op, actor=name, object_id='o-1', **request)['outcome']
        assert outcome == ('ACCEPTED' if op == allowed else 'AUTHORIZATION_DENIED'), op


@pytest.mark.parametrize('kind', [WORK_ITEM, RECORD])
def test_adapter_names_lifecycle_actions_after_the_requested_state(session, kind):
    """A denial echoes the action name, so the name must be what was requested."""
    send(session, 'create', actor='writer', object_id='o-1', type=kind, initial_state={'title': 'first'})
    denied = send(session, 'transition', actor='updater', object_id='o-1', type=kind, to='active')
    assert denied['outcome'] == 'AUTHORIZATION_DENIED'
    assert denied['caller_result']['result']['action'] == 'active'
    accepted = send(session, 'transition', actor='writer', object_id='o-1', type=kind, to='active')
    assert accepted['outcome'] == 'ACCEPTED'
    assert accepted['semantic_view']['canonical_history_summary'][-1]['effect'] == 'lifecycle_transition'
