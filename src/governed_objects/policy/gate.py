# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""The policy evaluator as the runtime applies it: a restored object is usable
only while its governance reference resolves against the current governance
configuration (PRC-GOV-001). Locally created objects follow the current
configuration and are not rechecked."""

from __future__ import annotations

from collections.abc import Callable

from governed_objects.domain.models import Actor, Decision, GovernedObject
from governed_objects.interchange.governance import TypeScopedGovernance
from governed_objects.policy.evaluator import PolicyDecision, PolicyEvaluator
from governed_objects.policy.reasons import DenyReason
from governed_objects.types.schema import ObjectTypeDefinition


class GovernedPolicy:
    def __init__(
        self, policy: PolicyEvaluator, governance: TypeScopedGovernance | None,
        restored: Callable[[str], bool],
    ) -> None:
        self.policy = policy
        self.governance = governance
        self._restored = restored

    def resolves(self, obj: GovernedObject) -> bool:
        """A restored object's reference resolves only if it is the one
        currently configured for the object's exact type and version."""
        if not self._restored(obj.id):
            return True
        if obj.governance_reference is None or self.governance is None:
            return False
        return self.governance.reference_for(obj.type, obj.type_version) == obj.governance_reference

    def evaluate(
        self, actor: Actor, action: str, obj: GovernedObject | None, type_def: ObjectTypeDefinition, **context,
    ) -> PolicyDecision:
        decision = self.policy.evaluate(actor, action, obj, type_def, **context)
        # Asked after policy, so a requester without authority learns nothing.
        if decision.decision == Decision.ALLOW and obj is not None and not self.resolves(obj):
            required = decision.required_capabilities
            return PolicyDecision(
                Decision.DENY, "governance reference does not resolve", required, [], required,
                deny_reason=DenyReason.GOVERNANCE_UNRESOLVED,
            )
        return decision
