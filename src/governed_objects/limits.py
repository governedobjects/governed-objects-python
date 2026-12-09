# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Resource limits of this runtime, in one configuration a host may set.

They are limits of this implementation, not rules of the specification or of
the portable representation. In every field, zero or less selects the default;
there is no unlimited setting, and an infinite or NaN value raises
``ValueError``."""

from __future__ import annotations

import math
from dataclasses import dataclass, fields


@dataclass(frozen=True)
class Limits:
    # Import. A bundle over a limit is refused whole (IMPORT_LIMIT_EXCEEDED).
    max_objects: int = 10_000
    max_events_per_object: int = 100_000
    # Current, creation-baseline and history triples of one object together.
    max_relationship_entries_per_object: int = 200_000
    # For artifact text, its length in bytes. For a bundle value, the bytes of
    # every string plus one per object, history entry, triple and state field.
    max_bundle_bytes: int = 32 << 20
    # JSON values in artifact text, and how deeply they may nest.
    max_artifact_values: int = 2_000_000
    max_artifact_depth: int = 64
    # Objects and lists among those values.
    max_artifact_containers: int = 500_000

    # Traversal. A result cut off by one of these says so.
    max_traversal_depth: int = 32
    max_traversal_results: int = 10_000
    max_traversal_objects: int = 50_000

    # Records of refused and conflicting requests. The oldest are dropped, and
    # the number dropped is recorded.
    max_audit_records_per_object: int = 1_000
    max_audit_records: int = 100_000

    # Per-object change reservation: how long one lasts before another writer
    # may take it over, and how long a writer waits for it.
    lease_seconds: float = 60.0
    contention_wait_seconds: float = 5.0

    def __post_init__(self) -> None:
        for item in fields(self):
            value = getattr(self, item.name)
            if isinstance(value, float) and not math.isfinite(value):
                raise ValueError(f"limit {item.name} must be finite")
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not value > 0:
                object.__setattr__(self, item.name, item.default)
