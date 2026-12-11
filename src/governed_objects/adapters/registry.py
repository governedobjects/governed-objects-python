# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Adapter registry — resolves the adapter for a governed object."""

from __future__ import annotations

from typing import Any

from governed_objects.adapters.base import TypeAdapter
from governed_objects.domain.models import Actor, GovernedObject, ValidationCheck
from governed_objects.types.schema import ObjectTypeDefinition


class _NoDomainRules(TypeAdapter):
    """For a type with no registered adapter: no domain rules, as create applies.

    Everything else keeps the base default: no hydration, local execution, no
    observation verdict and unfiltered adapter read data. Authorization,
    lifecycle, read rules, version checks, limits and history are enforced by
    the runtime, not here.
    """

    def supports(self, object_type: str) -> bool:
        return True

    def validate_create(
        self, type_def: ObjectTypeDefinition, data: dict[str, Any],
    ) -> tuple[bool, list[ValidationCheck], str]:
        return True, [], ""

    def validate_transition(
        self, obj: GovernedObject, type_def: ObjectTypeDefinition, action: str, actor: Actor,
    ) -> tuple[bool, list[ValidationCheck], str]:
        return True, [], ""


_NO_DOMAIN_RULES = _NoDomainRules()


class AdapterRegistry:
    def __init__(self, adapters: list[TypeAdapter]) -> None:
        self._adapters = adapters

    def resolve(self, obj: GovernedObject) -> TypeAdapter:
        """The registered adapter for the object's type, or one with no domain rules."""
        adapter = self.for_type(obj.type)
        return _NO_DOMAIN_RULES if adapter is None else adapter

    def for_type(self, object_type: str) -> TypeAdapter | None:
        for adapter in self._adapters:
            if adapter.supports(object_type):
                return adapter
        return None
