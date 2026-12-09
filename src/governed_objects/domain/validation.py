# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Shape of caller input, checked before any of it is interpreted. These
checks look at nothing but the values themselves."""

from __future__ import annotations

import math
from collections.abc import Mapping
from typing import Any

from governed_objects.domain.command import Command, CreateObject, ReadObject
from governed_objects.domain.command_context import CommandContext

MAX_NESTING = 100
MAX_INTEGER_BITS = 4096
_INT64 = range(-(2**63), 2**63)


def is_text(value: Any) -> bool:
    """A string that can be stored: one with no unpaired surrogate."""
    if not isinstance(value, str):
        return False
    try:
        value.encode()
    except UnicodeError:
        return False
    return True


def holds_only_text(value: Any) -> bool:
    """Whether every string anywhere in ``value`` is Unicode text. For values
    that do not arrive in a command, where only this is asked of them."""
    pending, seen = [value], set()
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            if not is_text(item):
                return False
        elif isinstance(item, (Mapping, list, tuple, set, frozenset)) and id(item) not in seen:
            seen.add(id(item))
            if isinstance(item, Mapping):
                pending.extend(item.keys())
                pending.extend(item.values())
            else:
                pending.extend(item)
    return True


def is_json_value(value: Any, _open: frozenset[int] = frozenset()) -> bool:
    """A value with a JSON form: text keys, finite numbers of bounded size,
    storable text, bounded nesting and no cycle. Tuples stand for arrays."""
    if value is None or isinstance(value, bool):
        return True
    if isinstance(value, int):
        return value.bit_length() <= MAX_INTEGER_BITS
    if isinstance(value, float):
        return math.isfinite(value)
    if isinstance(value, str):
        return is_text(value)
    if not isinstance(value, (dict, list, tuple)) or id(value) in _open or len(_open) >= MAX_NESTING:
        return False
    inside = _open | {id(value)}
    if isinstance(value, dict):
        return all(is_text(k) and is_json_value(v, inside) for k, v in value.items())
    return all(is_json_value(v, inside) for v in value)


def _is_json_object(value: Any) -> bool:
    return isinstance(value, dict) and is_json_value(value)


def context_problem(context: Any) -> str | None:
    if context is None:
        return None
    if not isinstance(context, CommandContext):
        return "command context is malformed"
    if not (is_text(context.command_id) and is_text(context.correlation_id)):
        return "command and correlation identities must be strings"
    if context.idempotency_key is not None and not is_text(context.idempotency_key):
        return "idempotency key must be a string"
    for value, label in ((context.application_id, "application identity"),
                         (context.mandate_id, "mandate identity"), (context.purpose, "purpose")):
        if value is not None and not is_text(value):
            return f"{label} must be a string"
    expected = context.expected_version
    if expected is not None and (type(expected) is not int or expected not in _INT64):
        return "expected version must be an integer"
    return None


def command_problem(command: Any) -> str | None:
    """Why ``command`` cannot be evaluated at all, or None. Relationship
    names have their own checks and outcomes."""
    if not isinstance(command, Command):
        return "unknown command"
    if not is_text(command.action):
        return "action must be a string"
    creating = isinstance(command, CreateObject)
    if not creating and command.object_id is not None and not is_text(command.object_id):
        return "object identity must be a string"
    if command.object_type is not None and not is_text(command.object_type):
        return "object type must be a string"
    payload = command.payload
    if not isinstance(payload, Mapping) or not all(is_text(key) for key in payload):
        return "payload has no canonical form"
    if creating:
        if not _is_json_object(payload.get("data", {})):
            return "object data must be a JSON object"
        if not _is_json_object(payload.get("metadata") or {}):
            return "object metadata must be a JSON object"
        if payload.get("state") is not None and not is_text(payload.get("state")):
            return "requested state must be a string"
    elif isinstance(command, ReadObject):
        fields = payload.get("fields")
        if fields is not None and not (isinstance(fields, (list, tuple)) and all(map(is_text, fields))):
            return "requested fields must be a list of names"
    elif command.action not in ("add_relationship", "remove_relationship"):
        if not _is_json_object(dict(payload)):
            return "payload has no canonical form"
    return None
