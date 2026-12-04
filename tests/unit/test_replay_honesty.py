# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Replay never presents a stored snapshot as reconstructed (EVT-BASELINE-001)
and never repairs relationship history (REL-COMPAT-001)."""
import sys
from pathlib import Path

import pytest

from governed_objects.domain.command import AddRelationship, CreateObject, TransitionState
from governed_objects.domain.models import Decision, GovernanceEvent, GovernedObject
from governed_objects.events.reducers.mandate import MandateEventReducer
from governed_objects.events.replay import EventReplayer, ReplayRefused
from governed_objects.types.extensions import TypeExtensionRegistry
from tests.fixtures.admission import LABEL, OWNER, RECORD, SECRET, canonical, ledger_runtime
from tests.fixtures.delegation import build
from tests.fixtures.reducers import SyntheticReducer

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'conformance-adapter'))
import adapter as shipped  # noqa: E402

from tests.unit.test_replay_reconstruction import send, session  # noqa: E402,F401


@pytest.fixture
def rt(tmp_path):
    runtime = ledger_runtime(tmp_path / 'replay.db')
    assert runtime.execute(CreateObject('o', RECORD, {'label': LABEL, 'secret': SECRET}),
                           actor=OWNER).decision == 'ALLOW'
    yield runtime
    runtime._store.close()


def replayer(runtime):
    return EventReplayer(runtime._store, runtime._extensions, runtime._types)


def accepted(runtime, oid, action, version, details, kind=RECORD, positioned=True):
    event = GovernanceEvent(
        object_id=oid, object_type=kind, type_version='1', actor_id='owner', actor_type='service',
        action=action, decision=Decision.ALLOW, event_type=f'object.{action}', previous_state='drafting',
        new_state='drafting', object_version=version, details=details)
    if positioned:
        runtime._store.append_accepted(event)
    else:
        runtime._store.append(event)


def assert_refused(runtime, oid):
    before = canonical(runtime)
    with pytest.raises(ReplayRefused):
        runtime.replay(oid)
    assert canonical(runtime) == before


def test_an_object_with_no_history_is_not_reconstructed(rt):
    rt._store.save(GovernedObject(id='ghost', type=RECORD, type_version='1', version=7,
                                  state='approved', data={'label': 'x', 'secret': 'y'}))
    with pytest.raises(ReplayRefused):
        replayer(rt).reconstruct('ghost')
    with pytest.raises(ReplayRefused):
        replayer(rt).reconstruct_relationships('ghost')
    assert_refused(rt, 'ghost')


def test_a_first_event_that_yields_no_state_is_not_reconstructed(tmp_path):
    runtime, _ = build(tmp_path / 'declined.db')
    runtime._store.save(GovernedObject(id='m', type='DelegatedMandate', type_version='1', version=2,
                                       state='active', data={'capabilities': ['signal.finish']}))
    accepted(runtime, 'm', 'activate', 2, {}, kind='DelegatedMandate')
    assert MandateEventReducer().reduce(None, runtime.accepted_history('m')[0]) is None
    with pytest.raises(ReplayRefused):
        EventReplayer(runtime._store, runtime._extensions, runtime._types).reconstruct('m')
    assert_refused(runtime, 'm')
    runtime._store.close()


class Declining:
    def reduce(self, obj, event):
        return None


def test_any_reducer_that_declines_the_first_event_is_refused(rt):
    extensions = TypeExtensionRegistry()
    extensions.register_reducer(RECORD, Declining())
    with pytest.raises(ReplayRefused):
        EventReplayer(rt._store, extensions, rt._types).reconstruct('o')


class DecliningOne:
    """A working reducer that yields no state for the event at one position."""

    def __init__(self, declined):
        self.declined = declined

    def reduce(self, obj, event):
        if self.declined in (event.history_position, event.action):
            return None
        return SyntheticReducer().reduce(obj, event)


@pytest.mark.parametrize('declined', [2, 3])
def test_a_later_event_the_reducer_declines_is_refused(rt, declined):
    for _ in range(2):
        assert rt.execute(TransitionState('o', 'touch'), actor=OWNER).decision == 'ALLOW'
    rt._extensions.register_reducer(RECORD, DecliningOne(declined))
    with pytest.raises(ReplayRefused):
        replayer(rt).reconstruct('o')
    assert_refused(rt, 'o')


def test_legacy_ordering_refuses_a_declined_later_event(rt):
    assert rt.execute(TransitionState('o', 'touch'), actor=OWNER).decision == 'ALLOW'
    rt._store._conn.execute('UPDATE events SET history_position=NULL')
    rt._store._conn.commit()
    rt._extensions.register_reducer(RECORD, DecliningOne('touch'))
    with pytest.raises(ReplayRefused):
        replayer(rt).reconstruct('o', allow_legacy=True)
    with pytest.raises(ReplayRefused):
        rt.replay('o', allow_legacy=True)


def test_a_reducer_that_returns_the_object_unchanged_still_replays(rt):
    assert rt.execute(AddRelationship('o', 'near', 'x'), actor=OWNER).decision == 'ALLOW'

    class KeepingRelationshipEvents:
        def reduce(self, obj, event):
            if event.action == 'add_relationship':
                return obj
            return SyntheticReducer().reduce(obj, event)

    rt._extensions.register_reducer(RECORD, KeepingRelationshipEvents())
    assert rt.replay('o').version == rt.get_object('o', raw=True).version


def edge(relation='near', target='x'):
    return {'relation': relation, 'target_id': target}


HISTORIES = {
    'duplicate-addition': [('add_relationship', edge()), ('add_relationship', edge())],
    'absent-removal': [('remove_relationship', edge())],
    'second-removal': [('add_relationship', edge()), ('remove_relationship', edge()),
                       ('remove_relationship', edge())],
}


@pytest.mark.parametrize('name', sorted(HISTORIES))
def test_relationship_history_is_never_repaired(rt, name):
    for version, (action, details) in enumerate(HISTORIES[name], 2):
        accepted(rt, 'o', action, version, details)
    with pytest.raises(ReplayRefused):
        replayer(rt).reconstruct_relationships('o')
    assert_refused(rt, 'o')


def test_a_baseline_listing_one_relationship_twice_is_refused(rt):
    rt._store.save(GovernedObject(id='twice', type=RECORD, type_version='1', state='drafting', data={}))
    accepted(rt, 'twice', 'create', 1, {'data': {}, 'relationships': [edge(), edge()]})
    with pytest.raises(ReplayRefused):
        replayer(rt).reconstruct_relationships('twice')
    assert_refused(rt, 'twice')


def test_adding_a_baseline_relationship_again_is_refused(rt):
    assert rt.execute(CreateObject('based', RECORD, {'label': 'l', 'secret': 's'},
                                   relationships=[edge()]), actor=OWNER).decision == 'ALLOW'
    accepted(rt, 'based', 'add_relationship', 2, edge())
    assert_refused(rt, 'based')


def test_legacy_ordering_applies_the_same_rule(rt):
    rt._store.save(GovernedObject(id='old', type=RECORD, type_version='1', state='drafting', data={}))
    accepted(rt, 'old', 'create', 1, {'data': {}}, positioned=False)
    accepted(rt, 'old', 'remove_relationship', 2, edge(), positioned=False)
    with pytest.raises(ReplayRefused):
        replayer(rt).reconstruct_relationships('old', allow_legacy=True)
    with pytest.raises(ReplayRefused):
        rt.replay('old', allow_legacy=True)


def test_ordinary_history_with_removal_and_re_addition_replays(rt):
    for command in (AddRelationship('o', 'near', 'x'), TransitionState('o', 'touch')):
        assert rt.execute(command, actor=OWNER).decision == 'ALLOW'
    assert rt.remove_relationship('o', 'near', 'x', actor=OWNER).decision == 'ALLOW'
    assert rt.add_relationship('o', 'near', 'x', actor=OWNER).decision == 'ALLOW'
    assert rt.replay('o') is not None
    assert [(r.relation, r.target_id) for r in rt.canonical_relationships('o')] == [('near', 'x')]


@pytest.mark.parametrize('kind', [shipped.WORK_ITEM, shipped.RECORD])
def test_adapter_refuses_replay_when_history_is_gone(session, kind):
    send(session, 'create', actor='writer', object_id='o-1', type=kind, initial_state={'title': 't'})
    session._store._conn.execute('DELETE FROM events')
    session._store._conn.commit()
    assert send(session, 'replay', object_id='o-1')['outcome'] == 'REFUSED'
