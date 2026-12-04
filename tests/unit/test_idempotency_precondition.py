# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""A receipt is bound to the request's precondition, and only a payload with
one unambiguous JSON form can be bound at all."""
import hashlib
import json

import pytest

from governed_objects.domain.command import Command, CreateObject
from governed_objects.domain.command_context import CommandContext
from tests.fixtures.admission import LABEL, OWNER, RECORD, SECRET, canonical, ledger_runtime


@pytest.fixture
def rt(tmp_path):
    runtime = ledger_runtime(tmp_path / 'keys.db')
    assert runtime.execute(CreateObject('o', RECORD, {'label': LABEL, 'secret': SECRET}),
                           actor=OWNER).decision == 'ALLOW'
    yield runtime
    runtime._store.close()


def run(runtime, payload=None, **context):
    context.setdefault('idempotency_key', 'k')
    return runtime.execute(Command('touch', 'o', payload=payload or {}), actor=OWNER,
                           command_context=CommandContext(**context))


@pytest.mark.parametrize('first,second', [(1, 999), (1, 2), (1, None), (None, 1)])
def test_a_changed_precondition_is_a_different_request(rt, first, second):
    assert run(rt, expected_version=first).decision == 'ALLOW'
    before = canonical(rt)
    result = run(rt, expected_version=second)
    assert result.deny_reason == 'IDEMPOTENCY_KEY_REUSED'
    assert canonical(rt) == before


def test_an_exact_retry_with_a_precondition_returns_the_receipt(rt):
    first = run(rt, expected_version=1)
    again = run(rt, expected_version=1)
    assert again.decision == 'ALLOW' and again.object_version == first.object_version == 2


def test_a_request_without_a_precondition_keeps_its_earlier_fingerprint(rt):
    """So a receipt stored by 0.3.0 for such a request is still replayed."""
    assert run(rt, {'note': 'n'}).decision == 'ALLOW'
    request = {'object_id': 'o', 'actor_id': OWNER.id, 'mandate_id': None, 'application_id': None,
               'purpose': None, 'action': 'touch', 'object_type': None, 'payload': {'note': 'n'}}
    expected = hashlib.sha256(json.dumps(request, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    assert rt._idempotency.get('o', OWNER.id, 'k').request_hash == expected


class Mapping(dict):
    pass


NOT_JSON = {
    'number-key': {'m': {1: 'a'}}, 'bool-key': {'m': {True: 'a'}}, 'null-key': {'m': {None: 'a'}},
    'top-level-key': {1: 'a'}, 'tuple': {'m': ('a',)}, 'nested-tuple': {'m': [{'n': ()}]},
    'set': {'m': {'a'}}, 'bytes': {'m': b'a'}, 'nan': {'m': float('nan')}, 'subclass': {'m': Mapping()},
}


@pytest.mark.parametrize('name', sorted(NOT_JSON))
def test_a_payload_that_is_not_json_native_is_refused_with_a_key(rt, name):
    before = canonical(rt)
    result = run(rt, NOT_JSON[name])
    assert result.decision == 'DENY' and result.deny_reason == 'SCHEMA_INVALID'
    assert canonical(rt) == before
    assert rt._idempotency.get('o', OWNER.id, 'k') is None


def test_a_colliding_key_form_cannot_reuse_a_receipt(rt):
    assert run(rt, {'m': {'1': 'a'}}).decision == 'ALLOW'
    before = canonical(rt)
    assert run(rt, {'m': {1: 'a'}}).decision == 'DENY'
    assert canonical(rt) == before


def test_without_a_key_the_payload_is_not_constrained(rt):
    result = rt.execute(Command('touch', 'o', payload={'m': ('a',)}), actor=OWNER)
    assert result.decision == 'ALLOW'
