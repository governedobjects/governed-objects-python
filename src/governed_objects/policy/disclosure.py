# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""The one shaping of object content returned to a requester.

Every path that returns object content to a requester shapes it here: the
type's ``field_access`` rules and the type adapter's read filter are applied
with the requester's effective authority (actor, mandate chain and
application intersected). Deciding whether the requester may read the object
at all is the policy evaluator's job and happens before this.
"""

from __future__ import annotations

from collections.abc import Sequence
from copy import deepcopy
from dataclasses import dataclass
from typing import Any

from governed_objects.adapters.registry import AdapterRegistry
from governed_objects.domain.models import Actor, CommandResult, Decision, GovernanceEvent, GovernedObject, ValidationCheck
from governed_objects.interchange.types import lifecycle_field, portable_type_of
from governed_objects.policy.context import AuthorizationContext
from governed_objects.types.registry import TypeRegistry
from governed_objects.types.schema import ObjectTypeDefinition

# Event details a requester with withheld fields may still receive. Anything
# else, including diagnostic text, may carry a withheld value.
_PLAIN_DETAILS = (
    "action_recorded", "command_context", "conflict_reason", "deny_reason", "expected_version",
    "actual_version", "governance_reference", "observation_id", "provider_actor_id",
    "provider_event_id", "provider_name", "actor_provenance", "relation", "relationships",
    "resolved_by", "source", "target_id", "target_type",
)


def effective_capabilities(actor: Actor, auth: AuthorizationContext | None) -> frozenset[str]:
    """Actor, mandate chain and application capabilities intersected."""
    held = frozenset(actor.capabilities)
    if auth is None:
        return held
    if auth.resolved_mandate is not None:
        held &= auth.resolved_mandate.capabilities
    elif auth.mandate is not None or auth.mandate_id is not None:
        return frozenset()
    if auth.application is not None:
        held &= frozenset(auth.application.capabilities)
    elif auth.application_id is not None:
        return frozenset()
    return held


def protected_fields(type_def: ObjectTypeDefinition, capabilities: frozenset[str]) -> frozenset[str]:
    """Fields whose ``field_access`` rule the capabilities do not meet. A rule
    that lists no capability admits nobody."""
    return frozenset(
        name for name, rule in type_def.field_access.items()
        if not rule.read or not capabilities.issuperset(rule.read)
    )


def _state_names(type_def: ObjectTypeDefinition) -> frozenset[str]:
    """The names that stand for the lifecycle state rather than a data field."""
    portable = portable_type_of(type_def)
    lifecycle = lifecycle_field(portable) if portable is not None else None
    names = {lifecycle} if lifecycle is not None else set()
    if "state" not in type_def.fields:
        names.add("state")
    return frozenset(names)


def state_protected(type_def: ObjectTypeDefinition, protected: frozenset[str]) -> bool:
    return bool(protected & _state_names(type_def))


@dataclass(frozen=True)
class ReadView:
    data: dict[str, Any]
    withheld: list[str]
    state_withheld: bool
    # Something about this object is hidden from the requester, so free text
    # about it must not be returned either.
    restricted: bool


class ReadShaper:
    def __init__(self, types: TypeRegistry, adapters: AdapterRegistry) -> None:
        self._types = types
        self._adapters = adapters

    def view(
        self, obj: GovernedObject, actor: Actor, auth: AuthorizationContext | None = None,
        fields: Sequence[str] = (),
    ) -> ReadView:
        type_def = self._types.get(obj.type)
        capabilities = effective_capabilities(actor, auth)
        protected = protected_fields(type_def, capabilities)
        state_withheld = state_protected(type_def, protected)
        data, withheld = deepcopy(obj.data), []
        adapter = self._adapters.for_type(obj.type)
        if adapter is not None:
            # The filter sees only the authority in effect for this request.
            narrowed = actor.model_copy(
                update={"capabilities": [c for c in actor.capabilities if c in capabilities]}
            )
            data, denied = adapter.filter_read_data(obj.model_copy(deep=True), type_def, narrowed, list(fields))
            withheld = list(denied)
        data = {name: value for name, value in data.items() if name not in protected}
        # Decided by the type and the request alone: whether the object holds a
        # protected field is itself something the requester may not learn.
        state_names = _state_names(type_def)
        withheld += sorted(
            name for name in protected - state_names
            if name not in withheld and (not fields or name in fields)
        )
        restricted = bool(protected or withheld) or (not fields and data != obj.data)
        return ReadView(data, withheld, state_withheld, restricted)

    def object(
        self, obj: GovernedObject, actor: Actor, auth: AuthorizationContext | None = None,
        fields: Sequence[str] = (),
    ) -> GovernedObject:
        view = self.view(obj, actor, auth, fields)
        metadata = dict(obj.metadata)
        restricted = view.restricted
        observed = metadata.get("_provider_observed")
        if isinstance(observed, dict):
            seen = self.view(
                obj.model_copy(deep=True, update={"data": deepcopy(observed.get("data") or {})}), actor, auth
            )
            if restricted or seen.restricted:
                restricted = True
                kept = {k: observed[k] for k in ("state", "source", "observed_at") if k in observed}
                if view.state_withheld:
                    kept.pop("state", None)
                metadata["_provider_observed"] = {**kept, "data": seen.data}
        if not restricted:
            return obj if view.data == obj.data else obj.model_copy(update={"data": view.data})
        metadata.pop("_provider_repair_echo", None)
        update: dict[str, Any] = {"data": view.data, "metadata": metadata}
        if view.state_withheld:
            update["state"] = ""
        return obj.model_copy(update=update)

    def event(
        self, event: GovernanceEvent, stored: GovernedObject, actor: Actor,
        auth: AuthorizationContext | None = None, *, current: ReadView | None = None,
    ) -> tuple[GovernanceEvent, bool]:
        """The event with every data image shaped, and whether anything of this
        event or of the current object is hidden from the requester. ``current``
        is the view of ``stored`` where the caller has already decided it."""
        current = current or self.view(stored, actor, auth)
        restricted = current.restricted
        details = deepcopy(event.details)

        def image(data: Any, state: str | None) -> dict[str, Any]:
            nonlocal restricted
            if not isinstance(data, dict):
                restricted = restricted or data is not None
                return {}
            view = self.view(
                stored.model_copy(deep=True, update={"data": deepcopy(data), "state": state or stored.state}),
                actor, auth,
            )
            restricted = restricted or view.restricted
            return view.data

        shaped: dict[str, Any] = {}
        if "data" in details:
            shaped["data"] = image(details["data"], event.new_state)
        post = details.get("accepted_post_image")
        if isinstance(post, dict):
            holder = dict(post)
            holder["data"] = image(post.get("data"), event.new_state)
            if current.state_withheld:
                holder.pop("state", None)
            shaped["accepted_post_image"] = holder
        if "field" in details:
            name = details["field"]
            shaped["field"] = name
            for side in ("previous", "new"):
                if side not in details:
                    continue
                if name == "state":
                    if not current.state_withheld:
                        shaped[side] = details[side]
                    continue
                probe = {**stored.data, name: details[side]}
                visible = image(probe, event.new_state)
                if name in visible and visible[name] == details[side]:
                    shaped[side] = details[side]
        if not restricted:
            return event, False
        shaped.update({key: details[key] for key in _PLAIN_DETAILS if key in details})
        if "validation_checks" in details:
            shaped["validation_checks"] = [
                {"name": c.get("name"), "passed": c.get("passed"), "message": ""}
                for c in details["validation_checks"] if isinstance(c, dict)
            ]
        update: dict[str, Any] = {"details": shaped}
        if event.decision != Decision.ALLOW:
            update["reason"] = ""
        if current.state_withheld:
            update.update(previous_state=None, new_state=None)
        return event.model_copy(update=update), True

    def result(
        self, result: CommandResult, stored: GovernedObject, actor: Actor,
        auth: AuthorizationContext | None = None,
    ) -> tuple[CommandResult, bool] | None:
        """A command result shaped as a read of ``stored`` would be, with
        whether anything was hidden; None when nothing readable remains."""
        base = self.view(
            stored.model_copy(
                deep=True,
                update={"data": deepcopy(result.data or stored.data), "state": result.new_state or stored.state},
            ),
            actor, auth,
        )
        if base.withheld and not base.data:
            return None
        events = [self.event(event, stored, actor, auth) for event in result.events]
        if not (base.restricted or any(hidden for _, hidden in events)):
            return result, False
        update: dict[str, Any] = {
            "data": base.data if result.data else {},
            "events": [event for event, _ in events],
            "validation_checks": [
                ValidationCheck(name=c.name, passed=c.passed, message="") for c in result.validation_checks
            ],
        }
        if base.state_withheld:
            update.update(previous_state=None, new_state=None)
        return result.model_copy(update=update), True
