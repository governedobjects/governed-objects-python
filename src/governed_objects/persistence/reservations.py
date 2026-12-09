# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Per-object change reservations: a lease that lets one writer work on an
object, including in a backing system, without holding the database lock.

A lease is identified by a token. A change is committed only while its token
still holds the object, which fences off a writer whose lease expired. The row
of a change that may have had an external effect but was not committed is kept
as operational evidence; it is never Canonical History."""

from __future__ import annotations

import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from uuid import uuid4

from governed_objects.persistence.sqlite import SQLiteStore

# A reservation for a change that reaches outside the runtime, and one that
# does not. Only the first can leave evidence behind.
EFFECT = "effect"
LOCAL = "local"

LEASE_EXPIRED = "lease_expired"
EFFECT_NOT_COMMITTED = "effect_not_committed"
EFFECT_UNKNOWN = "effect_unknown"


@dataclass(frozen=True)
class Reservation:
    token: str
    object_id: str


class ChangeReservations:
    def __init__(self, store: SQLiteStore, *, lease_seconds: float, wait_seconds: float) -> None:
        self._store = store
        self.lease_seconds = lease_seconds
        self.wait_seconds = wait_seconds
        # Objects the current thread holds: it never waits for itself.
        self._local = threading.local()
        with store._connection_guard:
            store._require_autonomous()
            store._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS change_reservations (
                    token TEXT PRIMARY KEY,
                    object_id TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    acquired_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    outcome TEXT,
                    detail TEXT
                );
                CREATE UNIQUE INDEX IF NOT EXISTS idx_change_reservations_held
                    ON change_reservations(object_id) WHERE outcome IS NULL;
                """
            )
            store._conn.commit()

    def _held(self) -> set[str]:
        if not hasattr(self._local, "objects"):
            self._local.objects = set()
        return self._local.objects

    def _try(self, object_id: str, actor_id: str, action: str, kind: str) -> Reservation | None:
        with self._store.observation_transaction():
            if self._current_holder(object_id) is not None:
                return None
            now = time.time()
            # What is left of an expired lease.
            self._store._conn.execute(
                "UPDATE change_reservations SET outcome = ? "
                "WHERE object_id = ? AND outcome IS NULL AND kind = ?",
                (LEASE_EXPIRED, object_id, EFFECT),
            )
            self._store._conn.execute(
                "DELETE FROM change_reservations WHERE object_id = ? AND outcome IS NULL",
                (object_id,),
            )
            row = self._store._conn.execute(
                "SELECT version FROM objects WHERE id = ?", (object_id,)
            ).fetchone()
            token = uuid4().hex
            self._store._conn.execute(
                "INSERT INTO change_reservations (token, object_id, actor_id, action, kind, version, "
                "acquired_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (token, object_id, actor_id, action, kind, row[0] if row else 0,
                 now, now + self.lease_seconds),
            )
            return Reservation(token, object_id)

    def _current_holder(self, object_id: str) -> str | None:
        with self._store._connection_guard:
            row = self._store._conn.execute(
                "SELECT token FROM change_reservations "
                "WHERE object_id = ? AND outcome IS NULL AND expires_at > ?",
                (object_id, time.time()),
            ).fetchone()
            return None if row is None else row[0]

    def wait_until_free(self, object_id: str) -> bool:
        """Wait, for the bounded time, until nothing holds the object."""
        deadline = time.monotonic() + self.wait_seconds
        pause = 0.002
        while self._current_holder(object_id) is not None:
            if object_id in self._held() or time.monotonic() >= deadline:
                return False
            time.sleep(pause)
            pause = min(pause * 2, 0.05)
        return True

    def is_free(self, object_id: str) -> bool:
        return self._current_holder(object_id) is None

    @contextmanager
    def reserve(self, object_id: str, actor_id: str, action: str, kind: str):
        """The reservation, or None when another writer kept the object for the
        whole waiting time. It is released on exit unless it was abandoned."""
        deadline = time.monotonic() + self.wait_seconds
        lease = None
        while lease is None:
            if not self.wait_until_free(object_id):
                break
            lease = self._try(object_id, actor_id, action, kind)
            if lease is None and time.monotonic() >= deadline:
                break
        if lease is None:
            yield None
            return
        self._held().add(object_id)
        try:
            yield lease
        finally:
            self._held().discard(object_id)
            self._release(lease)

    def holds(self, lease: Reservation) -> bool:
        """Whether this lease still holds its object. Asked inside the commit
        transaction."""
        return self._current_holder(lease.object_id) == lease.token

    def _release(self, lease: Reservation) -> None:
        with self._store._connection_guard:
            self._store._conn.execute(
                "DELETE FROM change_reservations WHERE token = ? AND outcome IS NULL", (lease.token,)
            )
            self._store._commit_if_autonomous()

    def abandon(self, lease: Reservation, outcome: str, detail: str) -> None:
        """Keep the row as evidence that an external effect may exist without a
        committed change."""
        with self._store._connection_guard:
            self._store._conn.execute(
                "UPDATE change_reservations SET outcome = ?, detail = ? WHERE token = ?",
                (outcome, detail[:1000], lease.token),
            )
            self._store._commit_if_autonomous()

    def uncommitted(self, object_id: str | None = None) -> list[dict]:
        """Changes that may have had an external effect and were not committed,
        including leases that expired without being released."""
        query = (
            "SELECT token, object_id, actor_id, action, version, acquired_at, expires_at, outcome, detail "
            "FROM change_reservations WHERE kind = ? AND (outcome IS NOT NULL OR expires_at <= ?)"
        )
        values: list = [EFFECT, time.time()]
        if object_id is not None:
            query += " AND object_id = ?"
            values.append(object_id)
        with self._store._connection_guard:
            rows = self._store._conn.execute(query + " ORDER BY acquired_at", values).fetchall()
        return [{**dict(row), "outcome": row["outcome"] or LEASE_EXPIRED} for row in rows]
