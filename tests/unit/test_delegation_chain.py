# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""A mandate stays bound to its chain: fixed principal, delegate and parent,
no widening after creation, and every principal in the chain limiting it
(DEL-NARROW-001, DEL-CHAIN-001, DEL-EFFECT-001)."""
from datetime import timedelta

import pytest

from governed_objects.delegation.scope import MandateScope
from governed_objects.domain.command import (
    AddRelationship, CreateObject, RemoveRelationship, TransitionState,
)
from governed_objects.domain.command_context import CommandContext
from governed_objects.interchange.importer import ImportBundle, ImportObject, ImportRefused
from governed_objects.interchange import (
    GOVERNANCE_REFERENCE_MODEL, HISTORY_COMPLETENESS, HISTORY_POSITION_MODEL, IMPORT_SPEC_REVISIONS,
)
from governed_objects.observations.models import ExternalObservation, FieldChange, ObservationDecision
from governed_objects.providers.binding import ProviderBinding
from governed_objects.registration.service import RegistrationRefused
from tests.fixtures.delegation import (
    CAPS, DELEGATE, NOW, OWNER, WORKER, build, recorded_denials, session, snapshot,
)

SIGNAL = ['signal.finish', 'signal.read']


def scoped_ids(targets, store):
    return MandateScope(object_ids=frozenset(targets))


@pytest.fixture
def rt(tmp_path):
    runtime, _ = build(tmp_path / 'chain.db', scope_decoder=scoped_ids)
    yield runtime
    runtime._store.close()


def edge(relation, target):
    return {'relation': relation, 'target_id': target}


def declare(runtime, mid, principal, delegate, parent=None, *, in_data=False, scoped_to=(),
            activate=True, **data):
    """A mandate whose parent link is held as ``derived_from``, and also in data
    when ``in_data`` is set."""
    values = {'capabilities': SIGNAL, 'scope': {}, **data}
    if parent and in_data:
        values['parent_mandate_id'] = parent
    relationships = [edge('delegated_by', principal.id), edge('delegated_to', delegate.id)]
    if parent:
        relationships.append(edge('derived_from', parent))
    relationships += [edge('scoped_to', target) for target in scoped_to]
    created = runtime.execute(CreateObject(mid, 'DelegatedMandate', values, relationships=relationships),
                              actor=principal)
    assert created.decision == 'ALLOW', created.reason
    if activate:
        assert runtime.execute(TransitionState(mid, 'activate'), actor=principal).decision == 'ALLOW'


def finish(runtime, mandate, requester, oid='a'):
    return session(runtime, mandate, actor=requester, purpose=None).execute(
        TransitionState(oid, 'finish'), expected_version=runtime._store.get(oid).version)


def read(runtime, mandate, requester, oid='a'):
    return session(runtime, mandate, actor=requester, purpose=None).read(oid)


def change(runtime, command, requester):
    version = runtime._store.get(command.object_id).version
    return runtime.execute(command, actor=requester,
                           command_context=CommandContext(expected_version=version))


def refused(runtime, command, requester):
    before = snapshot(runtime)
    result = change(runtime, command, requester)
    assert result.decision == 'DENY', result.reason
    assert result.deny_reason == 'RELATIONSHIP_INVALID'
    assert result.outcome_category == 'SEMANTICALLY_INVALID'
    assert snapshot(runtime) == before


def set_capabilities(runtime, principal, caps):
    runtime._delegation.actor_source.__self__[principal.id] = principal.model_copy(
        update={'capabilities': sorted(caps)})


# --- the parent link, principal and delegate are fixed at creation -----------

@pytest.mark.parametrize('in_data', [False, True])
def test_parent_link_cannot_be_cut_and_the_child_follows_its_parent(rt, in_data):
    declare(rt, 'p', OWNER, DELEGATE)
    declare(rt, 'child', DELEGATE, WORKER, 'p', in_data=in_data)
    refused(rt, RemoveRelationship('child', 'derived_from', 'p'), DELEGATE)
    assert rt.mandates.revoke('p', actor=OWNER) is not None
    result = finish(rt, 'child', WORKER)
    # Under a revoked chain the requester cannot read the target either.
    assert result.decision == 'DENY' and result.deny_reason == 'READ_NOT_AUTHORIZED'
    assert recorded_denials(rt, 'a', 'finish')[-1:] == ['PARENT_MANDATE_REVOKED']


STRUCTURAL = {
    'add-second-parent': AddRelationship('child', 'derived_from', 'other'),
    'remove-parent': RemoveRelationship('child', 'derived_from', 'p'),
    'add-second-principal': AddRelationship('child', 'delegated_by', 'owner'),
    'remove-principal': RemoveRelationship('child', 'delegated_by', 'delegate'),
    'add-second-delegate': AddRelationship('child', 'delegated_to', 'owner'),
    'remove-delegate': RemoveRelationship('child', 'delegated_to', 'worker'),
    'give-a-root-a-parent': AddRelationship('p', 'derived_from', 'other'),
}


@pytest.mark.parametrize('state', ['draft', 'active', 'revoked'])
@pytest.mark.parametrize('name', sorted(STRUCTURAL))
def test_structural_relationships_are_fixed_at_creation(rt, name, state):
    declare(rt, 'p', OWNER, DELEGATE, activate=state != 'draft')
    declare(rt, 'other', OWNER, DELEGATE)
    if state == 'draft':
        # A child needs an effective parent to be issued.
        assert rt.mandates.activate('p', actor=OWNER) is not None
    declare(rt, 'child', DELEGATE, WORKER, 'p', activate=state != 'draft')
    command = STRUCTURAL[name]
    requester = OWNER if command.object_id == 'p' else DELEGATE
    if state == 'revoked':
        assert rt.mandates.revoke(command.object_id, actor=requester) is not None
    refused(rt, command, requester)


def test_a_parent_held_only_in_data_cannot_gain_a_relationship_later(rt):
    declare(rt, 'p', OWNER, DELEGATE)
    created = rt.execute(CreateObject('child', 'DelegatedMandate',
        {'capabilities': SIGNAL, 'scope': {}, 'parent_mandate_id': 'p'},
        relationships=[edge('delegated_by', 'delegate'), edge('delegated_to', 'worker')]), actor=DELEGATE)
    assert created.decision == 'ALLOW'
    refused(rt, AddRelationship('child', 'derived_from', 'p'), DELEGATE)


def test_requests_that_change_nothing_and_unrelated_relationships_stay_allowed(rt):
    declare(rt, 'p', OWNER, DELEGATE)
    declare(rt, 'child', DELEGATE, WORKER, 'p')
    for command in (AddRelationship('child', 'derived_from', 'p'),
                    RemoveRelationship('child', 'derived_from', 'other'),
                    AddRelationship('child', 'note', 'a'),
                    RemoveRelationship('child', 'note', 'a')):
        assert change(rt, command, DELEGATE).decision == 'ALLOW'
    assert finish(rt, 'child', WORKER).decision == 'ALLOW'


def test_unauthorized_requester_learns_only_of_the_authorization_denial(rt):
    declare(rt, 'p', OWNER, DELEGATE)
    outsider = OWNER.model_copy(update={'id': 'outsider', 'capabilities': []})
    result = change(rt, RemoveRelationship('p', 'delegated_to', 'delegate'), outsider)
    assert (result.outcome_category, result.deny_reason) == ('AUTHORIZATION_DENIED', 'READ_NOT_AUTHORIZED')
    assert recorded_denials(rt, 'p', 'remove_relationship')[-1:] == ['ACTOR_CAPABILITY_MISSING']


# --- scope relationships may only narrow -------------------------------------

@pytest.mark.parametrize('before,command', [
    (('a',), AddRelationship('p', 'scoped_to', 'b')),
    (('a',), RemoveRelationship('p', 'scoped_to', 'a')),
])
def test_scope_relationship_change_cannot_widen_a_mandate(rt, before, command):
    declare(rt, 'p', OWNER, DELEGATE, scoped_to=before)
    refused(rt, command, OWNER)
    assert read(rt, 'p', DELEGATE, 'b').decision == 'DENY'


def test_scope_relationship_change_may_narrow_a_mandate(rt):
    declare(rt, 'p', OWNER, DELEGATE)
    assert change(rt, AddRelationship('p', 'scoped_to', 'a'), OWNER).decision == 'ALLOW'
    assert read(rt, 'p', DELEGATE, 'b').decision == 'DENY'
    declare(rt, 'two', OWNER, DELEGATE, scoped_to=('a', 'b'))
    assert change(rt, RemoveRelationship('two', 'scoped_to', 'b'), OWNER).decision == 'ALLOW'
    assert read(rt, 'two', DELEGATE, 'b').decision == 'DENY'
    assert read(rt, 'two', DELEGATE, 'a').decision == 'ALLOW'


def test_concurrent_narrowing_removals_cannot_combine_into_unrestricted_scope(rt, monkeypatch):
    declare(rt, 'p', OWNER, DELEGATE, scoped_to=('a', 'b'))
    admit = rt._validate_mandate_candidate
    pending = [RemoveRelationship('p', 'scoped_to', 'b')]
    inner = []

    def admit_then_interleave(*args, **kwargs):
        outcome = admit(*args, **kwargs)
        if pending:
            inner.append(rt.execute(pending.pop(), actor=OWNER).decision)
        return outcome

    monkeypatch.setattr(rt, '_validate_mandate_candidate', admit_then_interleave)
    result = rt.execute(RemoveRelationship('p', 'scoped_to', 'a'), actor=OWNER)
    # The removal under way holds the mandate, so the other is told to retry.
    assert (result.decision, inner) == ('ALLOW', ['CONFLICT'])
    assert read(rt, 'p', DELEGATE, 'c').decision == 'DENY'
    # The retry would leave no scope at all, and is refused.
    assert rt.execute(RemoveRelationship('p', 'scoped_to', 'b'), actor=OWNER).decision == 'DENY'
    assert read(rt, 'p', DELEGATE, 'c').decision == 'DENY'


# --- other mutation paths ----------------------------------------------------

def declarations(runtime, mid):
    obj = runtime._store.get(mid)
    return (obj.state, obj.data, sorted(
        (r.relation, r.target_id) for r in runtime.canonical_relationships(mid)))


def test_lifecycle_offers_no_way_back_from_revocation(rt):
    declare(rt, 'p', OWNER, DELEGATE)
    assert rt.mandates.revoke('p', actor=OWNER) is not None
    for action in ('activate', 'revoke', 'update'):
        assert rt.execute(TransitionState('p', action), actor=OWNER).decision == 'DENY'
    again = rt.execute(CreateObject('p', 'DelegatedMandate', {'capabilities': SIGNAL},
        relationships=[edge('delegated_by', 'owner'), edge('delegated_to', 'worker')]), actor=OWNER)
    assert again.deny_reason == 'IDENTITY_EXISTS'


@pytest.mark.parametrize('kind', ['data', 'state'])
def test_external_observation_cannot_change_a_mandate(rt, kind):
    declare(rt, 'p', OWNER, DELEGATE)
    assert rt.mandates.revoke('p', actor=OWNER) is not None
    before = declarations(rt, 'p')
    changes = {'capabilities': FieldChange(observed=sorted(CAPS))} if kind == 'data' else {}
    result = rt.ingest_observation(ExternalObservation(
        object_id='p', provider_name='outside', external_id='p', changes=changes,
        state_change=FieldChange(observed='active') if kind == 'state' else None))
    assert result.decision != ObservationDecision.ACCEPT
    if result.review_case_id:
        resolved = rt.resolve_review(result.review_case_id, resolution='ACCEPT_EXTERNAL', resolved_by='owner')
        assert resolved.decision != ObservationDecision.ACCEPT
    assert declarations(rt, 'p') == before


def test_provider_registration_cannot_introduce_a_mandate(rt):
    with pytest.raises(RegistrationRefused):
        rt.registration.register_with_binding(
            'p', 'DelegatedMandate', ProviderBinding(provider_type='local', provider_name='local'),
            state='active', context=rt.context)
    assert rt._store.get('p') is None


def test_import_cannot_introduce_a_mandate(rt):
    importer = OWNER.model_copy(update={'capabilities': ['interchange.import']})
    bundle = ImportBundle(
        objects=(ImportObject('p', 'DelegatedMandate', '1', 'ref', {}, (), '1', ()),), closed=False,
        spec_revision=sorted(IMPORT_SPEC_REVISIONS)[0], history_completeness=HISTORY_COMPLETENESS,
        history_position_model=HISTORY_POSITION_MODEL, governance_reference_model=GOVERNANCE_REFERENCE_MODEL)
    with pytest.raises(ImportRefused) as refusal:
        rt.import_interchange_bundle(bundle, actor=importer)
    assert refusal.value.code == 'UNSUPPORTED_TYPE'
    assert rt._store.get('p') is None


def test_replay_reconstructs_the_same_chain(rt):
    declare(rt, 'p', OWNER, DELEGATE)
    declare(rt, 'child', DELEGATE, WORKER, 'p')
    before = declarations(rt, 'child')
    assert rt.replay('child') is not None
    assert declarations(rt, 'child') == before


# --- every principal and every mandate in the chain --------------------------

CHAIN = (('g', OWNER, DELEGATE, None), ('p', DELEGATE, WORKER, 'g'), ('child', WORKER, DELEGATE, 'p'))


def chain(runtime, **data):
    for mid, principal, delegate, parent in CHAIN:
        declare(runtime, mid, principal, delegate, parent, in_data=True, **data)


def test_intermediate_principal_losing_a_capability_ends_it_for_delegates(rt):
    declare(rt, 'p', OWNER, DELEGATE)
    declare(rt, 'child', DELEGATE, WORKER, 'p')
    set_capabilities(rt, DELEGATE, CAPS - {'signal.finish'})
    before = snapshot(rt)
    result = finish(rt, 'child', WORKER)
    assert result.decision == 'DENY' and result.deny_reason == 'MANDATE_CAPABILITY_MISSING'
    assert snapshot(rt) == before
    assert read(rt, 'child', WORKER).decision == 'ALLOW'
    set_capabilities(rt, DELEGATE, CAPS)
    assert finish(rt, 'child', WORKER).decision == 'ALLOW'


@pytest.mark.parametrize('principal', [OWNER, DELEGATE, WORKER], ids=lambda a: a.id)
def test_every_principal_in_a_longer_chain_limits_the_leaf(rt, principal):
    chain(rt)
    assert finish(rt, 'child', DELEGATE).decision == 'ALLOW'
    # DELEGATE also requests, so check what the chain itself resolves to.
    set_capabilities(rt, principal, CAPS - {'signal.finish'})
    assert rt.mandate_resolver.resolve_authority('child').capabilities == {'signal.read'}
    assert finish(rt, 'child', DELEGATE, 'b').deny_reason == 'MANDATE_CAPABILITY_MISSING'


def test_a_principal_above_does_not_limit_mandates_outside_its_chain(rt):
    chain(rt)
    set_capabilities(rt, WORKER, CAPS - {'signal.finish'})
    assert finish(rt, 'child', DELEGATE, 'c').decision == 'DENY'
    assert finish(rt, 'g', DELEGATE).decision == 'ALLOW'
    assert finish(rt, 'p', WORKER, 'b').decision == 'ALLOW'


def test_grandchild_cannot_be_activated_with_what_an_intermediate_principal_lost(rt):
    declare(rt, 'g', OWNER, DELEGATE)
    declare(rt, 'p', DELEGATE, WORKER, 'g')
    declare(rt, 'child', WORKER, DELEGATE, 'p', activate=False)
    set_capabilities(rt, DELEGATE, CAPS - {'signal.finish'})
    before = snapshot(rt)
    result = rt.execute(TransitionState('child', 'activate'), actor=WORKER)
    assert result.decision == 'DENY' and result.deny_reason == 'MANDATE_INVALID'
    assert snapshot(rt) == before


def test_unresolvable_intermediate_principal_authorizes_nothing(rt):
    chain(rt)
    del rt._delegation.actor_source.__self__[WORKER.id]
    assert finish(rt, 'child', DELEGATE).decision == 'DENY'


@pytest.mark.parametrize('how', ['revoked', 'expired'])
@pytest.mark.parametrize('level', [0, 1, 2])
def test_revoking_or_expiring_any_mandate_ends_every_descendant(rt, level, how):
    chain(rt, valid_until=(NOW + timedelta(hours=1)).isoformat())
    mid, principal = CHAIN[level][0], CHAIN[level][1]
    if how == 'revoked':
        assert rt.mandates.revoke(mid, actor=principal) is not None
    else:
        # The clock is fixed; move this one mandate's end time into the past.
        stored = rt._store.get(mid)
        rt._store.save(stored.model_copy(update={'data': dict(
            stored.data, valid_until=(NOW - timedelta(seconds=1)).isoformat())}))
    for index, (descendant, _, delegate, _) in enumerate(CHAIN):
        result = finish(rt, descendant, delegate, 'abc'[index])
        assert result.decision == ('ALLOW' if index < level else 'DENY'), descendant
