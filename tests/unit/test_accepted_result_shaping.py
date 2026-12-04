# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""An accepted result discloses no more than the requester may read."""
import pytest

from governed_objects.domain.command import (
    AddRelationship, Command, CreateObject, ReadObject, RemoveRelationship, TransitionState,
)
from governed_objects.domain.command_context import CommandContext
from governed_objects.domain.models import CommandResult
from tests.fixtures.admission import (
    BLIND, LABEL, OWNER, PARTIAL, RECORD, SECRET, TARGET, ledger_runtime,
)


@pytest.fixture
def rt(tmp_path):
    runtime = ledger_runtime(tmp_path / 'shaping.db')
    assert runtime.execute(CreateObject('ledger-1', RECORD, {'label': LABEL, 'secret': SECRET},
                                        relationships=[{'relation': 'cites', 'target_id': TARGET}]),
                           actor=OWNER).decision == 'ALLOW'
    yield runtime
    runtime._store.close()


COMMANDS = {
    'transition': TransitionState('ledger-1', 'submit'),
    'update': Command('touch', 'ledger-1'),
    'relationship-add': AddRelationship('ledger-1', 'cites', 'another'),
    'relationship-remove': RemoveRelationship('ledger-1', 'cites', TARGET),
    'no-op-add': AddRelationship('ledger-1', 'cites', TARGET),
    'no-op-remove': RemoveRelationship('ledger-1', 'cites', 'never-there'),
}


def assert_minimal_receipt(runtime, result, action, object_id='ledger-1'):
    expected = CommandResult(
        decision='ALLOW', outcome_category='ACCEPTED', reason='accepted', action=action,
        object_id=object_id, object_version=runtime._store.get(object_id).version)
    assert result.model_dump(mode='json') == expected.model_dump(mode='json')
    serialized = result.model_dump_json()
    for protected in (SECRET, LABEL, TARGET, 'drafting', 'submitted'):
        assert protected not in serialized


@pytest.mark.parametrize('name', COMMANDS)
def test_accepted_result_without_read_authority_is_a_minimal_receipt(rt, name):
    command = COMMANDS[name]
    assert rt.execute(ReadObject('ledger-1'), actor=BLIND).decision == 'DENY'
    result = rt.execute(command, actor=BLIND)
    assert_minimal_receipt(rt, result, command.action)
    assert rt._store.get('ledger-1').version == (1 if name.startswith('no-op') else 2)


def test_accepted_create_without_read_authority_is_a_minimal_receipt(rt):
    result = rt.execute(CreateObject('ledger-2', RECORD, {'label': LABEL, 'secret': SECRET}), actor=BLIND)
    assert_minimal_receipt(rt, result, 'create', 'ledger-2')


@pytest.mark.parametrize('name', [*COMMANDS, 'create'])
def test_reader_receives_data_shaped_as_a_read_would_shape_it(rt, name):
    command = (CreateObject('ledger-2', RECORD, {'label': LABEL, 'secret': SECRET}) if name == 'create'
               else COMMANDS[name])
    result = rt.execute(command, actor=PARTIAL)
    assert result.decision == 'ALLOW'
    assert SECRET not in result.model_dump_json()
    read = rt.execute(ReadObject(command.object_id), actor=PARTIAL)
    assert read.data == {'label': LABEL}
    if name in ('transition', 'update', 'create'):
        assert result.data == read.data
        [event] = result.events
        shaped = event.details.get('accepted_post_image', event.details)['data']
        assert shaped == read.data
    # Shaping the returned copy never rewrites the stored record.
    assert rt._store.get(command.object_id).data['secret'] == SECRET
    stored = rt.accepted_history(command.object_id)
    assert SECRET in stored[0].model_dump_json()
    if name in ('transition', 'update'):
        assert stored[-1].details['accepted_post_image']['data']['secret'] == SECRET


def test_full_reader_keeps_the_full_result(rt):
    result = rt.execute(TransitionState('ledger-1', 'submit'), actor=OWNER)
    assert result.data == {'label': LABEL, 'secret': SECRET}
    assert (result.previous_state, result.new_state, result.object_version) == ('drafting', 'submitted', 2)
    assert result.events[0].details['accepted_post_image']['data'] == result.data


def test_read_authority_is_evaluated_in_the_command_context(rt):
    result = rt.execute(TransitionState('ledger-1', 'submit'), actor=BLIND,
                        command_context=CommandContext(purpose='anything'))
    assert_minimal_receipt(rt, result, 'submit')
