# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""SQLite-backed durable idempotency and command attempt tracking."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from governed_objects.domain.command import Command
from governed_objects.domain.command_context import CommandContext
from governed_objects.domain.models import Actor, CommandResult, Decision
from governed_objects.observations.validation import is_json_value
from governed_objects.persistence.sqlite import SQLiteStore, _connection_locked


@dataclass(frozen=True)
class Receipt:
    request_hash: str
    result: CommandResult


def request_fingerprint(command: Command, actor: Actor, context: CommandContext) -> str | None:
    """Canonical hash of everything a receipt is bound to, or None when the
    payload is not JSON-native: encoding would let distinct values, such as the
    keys ``1`` and ``"1"``, share a hash."""
    request = {
        "object_id": command.object_id,
        "actor_id": actor.id,
        "mandate_id": context.mandate_id,
        "application_id": context.application_id,
        "purpose": context.purpose,
        "action": command.action,
        "object_type": command.object_type,
        "payload": command.payload,
    }
    # Only when set, so an unconditional request hashes as it did before.
    if context.expected_version is not None:
        request["expected_version"] = context.expected_version
    try:
        if not is_json_value(command.payload, set()):
            return None
        encoded = json.dumps(request, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError, RecursionError):
        return None
    return hashlib.sha256(encoded.encode()).hexdigest()


class IdempotencyStore:
    """Persists idempotent command results and attempt metadata."""

    def __init__(self, store: SQLiteStore) -> None:
        self._store = store
        self._connection_guard = store._connection_guard
        self._ensure_schema()

    @_connection_locked
    def _ensure_schema(self) -> None:
        self._store._require_autonomous()
        self._store._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS command_attempts (
                command_id TEXT NOT NULL,
                object_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                correlation_id TEXT,
                status TEXT NOT NULL,
                provider_outcome TEXT,
                result_json TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (object_id, idempotency_key)
            );
            CREATE INDEX IF NOT EXISTS idx_command_attempts_command
                ON command_attempts(command_id);
            CREATE TABLE IF NOT EXISTS command_receipts (
                object_id TEXT NOT NULL,
                actor_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                request_hash TEXT NOT NULL,
                command_id TEXT NOT NULL,
                correlation_id TEXT,
                result_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (object_id, actor_id, idempotency_key)
            );
            """
        )
        self._store._conn.commit()

    @_connection_locked
    def get(self, object_id: str, actor_id: str, idempotency_key: str) -> Receipt | None:
        row = self._store._conn.execute(
            """
            SELECT request_hash, result_json FROM command_receipts
            WHERE object_id = ? AND actor_id = ? AND idempotency_key = ?
            """,
            (object_id, actor_id, idempotency_key),
        ).fetchone()
        if row is None:
            return None
        return Receipt(row["request_hash"], _result_from_json(row["result_json"]))

    @_connection_locked
    def put(
        self,
        object_id: str,
        actor_id: str,
        idempotency_key: str,
        request_hash: str,
        result: CommandResult,
        *,
        command_id: str | None = None,
        correlation_id: str | None = None,
    ) -> None:
        """Record the receipt of an accepted request; an existing one is never replaced."""
        self._store._conn.execute(
            """
            INSERT INTO command_receipts (
                object_id, actor_id, idempotency_key, request_hash,
                command_id, correlation_id, result_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                object_id,
                actor_id,
                idempotency_key,
                request_hash,
                command_id or "",
                correlation_id,
                json.dumps(_result_to_json(result)),
                datetime.now(UTC).isoformat(),
            ),
        )
        self._store._commit_if_autonomous()

    @_connection_locked
    def record_attempt(
        self,
        *,
        command_id: str,
        object_id: str,
        idempotency_key: str,
        correlation_id: str | None,
        status: str,
        provider_outcome: str | None = None,
    ) -> None:
        now = datetime.now(UTC).isoformat()
        self._store._conn.execute(
            """
            INSERT INTO command_attempts (
                command_id, object_id, idempotency_key, correlation_id,
                status, provider_outcome, result_json, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)
            ON CONFLICT(object_id, idempotency_key) DO UPDATE SET
                command_id=excluded.command_id,
                correlation_id=excluded.correlation_id,
                status=excluded.status,
                provider_outcome=excluded.provider_outcome,
                updated_at=excluded.updated_at
            """,
            (
                command_id,
                object_id,
                idempotency_key,
                correlation_id,
                status,
                provider_outcome,
                now,
                now,
            ),
        )
        self._store._commit_if_autonomous()


def _result_to_json(result: CommandResult) -> dict[str, Any]:
    return {
        "decision": result.decision.value,
        "reason": result.reason,
        "action": result.action,
        "object_id": result.object_id,
        "previous_state": result.previous_state,
        "new_state": result.new_state,
        "object_version": result.object_version,
        "data": result.data,
    }


def _result_from_json(raw: str) -> CommandResult:
    data = json.loads(raw)
    return CommandResult(
        decision=Decision(data["decision"]),
        reason=data.get("reason", ""),
        action=data.get("action", ""),
        object_id=data.get("object_id"),
        previous_state=data.get("previous_state"),
        new_state=data.get("new_state"),
        object_version=data.get("object_version"),
        data=data.get("data"),
    )
