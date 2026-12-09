# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Declarative type definitions for governed objects."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field, model_validator


class FieldSchema(BaseModel):
    type: str
    required: bool = False


class ActionDef(BaseModel):
    requires: list[str] = Field(default_factory=list)
    open: bool = False


class StateDef(BaseModel):
    transitions: dict[str, str] = Field(default_factory=dict)
    terminal: bool = False


class FieldAccessRule(BaseModel):
    read: list[str] = Field(default_factory=list)


def merge_field_access(
    parent: dict[str, FieldAccessRule], child: dict[str, FieldAccessRule],
) -> dict[str, FieldAccessRule]:
    """A reader must meet both rules. A rule that lists no capability admits
    nobody, and stays that way."""
    merged = {**parent, **child}
    for name in parent.keys() & child.keys():
        first, second = parent[name].read, child[name].read
        merged[name] = FieldAccessRule(
            read=list(dict.fromkeys([*first, *second])) if first and second else []
        )
    return merged


class ObjectTypeDefinition(BaseModel):
    """Declarative definition for a governed object type."""

    kind: str
    type_version: str = "1"
    extends: str | None = None
    fields: dict[str, FieldSchema] = Field(default_factory=dict, alias="schema")
    states: dict[str, StateDef] = Field(default_factory=dict)
    actions: dict[str, ActionDef] = Field(default_factory=dict)
    field_access: dict[str, FieldAccessRule] = Field(default_factory=dict)
    initial_state: str | None = None
    read_requires: list[str] = Field(default_factory=list)
    read_open: bool = False
    canonical_state_map: dict[str, str] = Field(default_factory=dict)
    extra: dict[str, Any] = Field(default_factory=dict)

    model_config = {"populate_by_name": True}

    @model_validator(mode="after")
    def _initial_state_is_declared(self) -> ObjectTypeDefinition:
        self.check_initial_state()
        return self

    def check_initial_state(self) -> None:
        """A type that declares states starts in one of them. A type that
        declares none may still name its initial state."""
        if self.initial_state is not None and self.states and self.initial_state not in self.states:
            raise ValueError(f"initial state {self.initial_state!r} of {self.kind!r} is not a declared state")

    @property
    def schema(self) -> dict[str, FieldSchema]:
        """Alias for fields — matches YAML key name."""
        return self.fields

    def default_state(self) -> str:
        if self.initial_state:
            return self.initial_state
        if self.states:
            return next(iter(self.states))
        return "active"

    def required_capabilities(self, action: str) -> list[str]:
        if action == "read":
            return self.read_requires
        action_def = self.actions.get(action)
        if action_def:
            return action_def.requires
        return []

    def is_open(self, action: str) -> bool:
        """Whether ``action`` (or ``"read"``) is explicitly opened to every
        actor regardless of declared capabilities. An undeclared or empty
        requirement list denies unless this marker is set."""
        if action == "read":
            return self.read_open
        action_def = self.actions.get(action)
        return bool(action_def and action_def.open)

    def allows_relationship_type(self, relation: str) -> bool:
        """Whether an object of this type may assert ``relation`` (TYPE-VALID-001).
        A non-empty declared list is exhaustive; an empty or absent list allows
        any type. A declaration that is not a list allows none."""
        declared = self.declared_relationship_types()
        if declared is None:
            return True
        if not isinstance(declared, (list, tuple)):
            return False
        return not declared or relation in declared

    def declared_relationship_types(self) -> Any:
        """The declaration as written, or None when there is none."""
        portable = self.extra.get("interchange_portable_type")
        return (self.extra if portable is None else portable).get("relationship_types")

    def within_relationship_types(self, limit: Any) -> ObjectTypeDefinition:
        """This definition as a subtype of a type declaring ``limit``: it
        inherits a restriction it does not declare, and may not widen one. An
        absent or empty ``limit`` restricts nothing."""
        if limit is None or (isinstance(limit, (list, tuple)) and not limit):
            return self
        own = self.declared_relationship_types()
        if own is None:
            extra = dict(self.extra)
            inherited = list(limit) if isinstance(limit, (list, tuple)) else limit
            portable = extra.get("interchange_portable_type")
            if portable is None:
                extra["relationship_types"] = inherited
            else:
                extra["interchange_portable_type"] = {**portable, "relationship_types": inherited}
            return self.model_copy(update={"extra": extra})
        # A declaration that is not a list allows nothing, so it never widens.
        if isinstance(own, (list, tuple)) and (
            not isinstance(limit, (list, tuple)) or not own or any(item not in limit for item in own)
        ):
            raise ValueError(f"{self.kind!r} widens the relationship types of {self.extends!r}")
        return self

    def within_field_access(self, limit: dict[str, FieldAccessRule]) -> ObjectTypeDefinition:
        """This definition as a subtype of a type with ``limit``: it inherits
        every rule and may only add restrictions to one."""
        merged = merge_field_access(limit, self.field_access)
        if merged == self.field_access:
            return self
        return self.model_copy(update={"field_access": merged})

    def transition_target(self, current_state: str, action: str) -> str | None:
        state_def = self.states.get(current_state)
        if not state_def:
            return None
        return state_def.transitions.get(action)

    def is_terminal(self, state: str) -> bool:
        state_def = self.states.get(state)
        return bool(state_def and state_def.terminal)

    def canonical_state(self, domain_state: str) -> str:
        """Map domain-specific lifecycle state to canonical primitive state."""
        return self.canonical_state_map.get(domain_state, domain_state)
