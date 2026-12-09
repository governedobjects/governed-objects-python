# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Permission-aware graph traversal."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable

from governed_objects.adapters.base import TypeAdapter
from governed_objects.adapters.context import AdapterContext
from governed_objects.adapters.registry import AdapterRegistry
from governed_objects.domain.models import Actor, GovernedObject
from governed_objects.domain.traversal import Traversal, TraversalResult, TraversalStep
from governed_objects.domain.validation import is_text
from governed_objects.limits import Limits
from governed_objects.materialization.service import MaterializationService
from governed_objects.persistence.sqlite import SQLiteStore
from governed_objects.policy.context import AuthorizationContext, AuthorizationContextError
from governed_objects.policy.disclosure import ReadShaper
from governed_objects.policy.evaluator import CapabilityPolicyEvaluator, PolicyEvaluator
from governed_objects.types.registry import TypeRegistry


class GraphTraversalService:
    """Traverse Governed Object relationships with authorization at each hop."""

    def __init__(
        self,
        store: SQLiteStore,
        type_registry: TypeRegistry,
        policy: PolicyEvaluator | None = None,
        adapters: list[TypeAdapter] | None = None,
        materializer: MaterializationService | None = None,
        context: AdapterContext | None = None,
        *,
        resolve_auth: Callable[[AuthorizationContext | None], AuthorizationContext | None] | None = None,
        shaper: ReadShaper | None = None,
        limits: Limits | None = None,
    ) -> None:
        self._limits = limits or Limits()
        self._store = store
        self._types = type_registry
        self._policy = policy or CapabilityPolicyEvaluator()
        self._adapters = [] if adapters is None else adapters
        self._materializer = materializer
        self._context = context
        self._resolve_auth = resolve_auth
        self._shaper = shaper or ReadShaper(
            type_registry,
            materializer._adapters if materializer is not None else AdapterRegistry(self._adapters),
        )

    def traverse(
        self,
        actor: Actor,
        start_object_id: str,
        *,
        max_depth: int = 3,
        relations: list[str] | None = None,
        auth: AuthorizationContext | None = None,
    ) -> Traversal:
        """Breadth first from the start object. ``truncated`` on the result says
        that a limit of this runtime, not the request, cut it off."""
        if self._resolve_auth is not None:
            auth = self._resolve_auth(auth)
        elif auth is not None:
            raise AuthorizationContextError()
        results = Traversal()
        if not is_text(start_object_id):
            return results
        start = self._materialize(start_object_id, actor, auth=auth)
        if start is None:
            return results

        limits = self._limits
        depth_limit = min(max_depth, limits.max_traversal_depth)
        # Every object is looked at once: it is marked when first met, whether
        # or not the requester may read it.
        seen: set[str] = {start_object_id}
        queue: deque[tuple[GovernedObject, list[TraversalStep], int]] = deque([(start, [], 0)])
        found = 1

        while queue:
            obj, path, depth = queue.popleft()
            results.append(TraversalResult(object=obj, depth=depth, path=path))

            if depth >= max_depth:
                continue
            # The limit has cut this traversal off: no further edge matters.
            if results.truncated and len(seen) >= limits.max_traversal_objects:
                continue

            for rel, neighbor_id, step_from, step_to in self._neighbors(obj.id):
                if relations is not None and rel.relation not in relations:
                    continue
                if neighbor_id in seen:
                    continue
                # Before any look at the object, whichever check would take it.
                if len(seen) >= limits.max_traversal_objects:
                    results.truncated = True
                    break
                seen.add(neighbor_id)
                if depth >= depth_limit or found >= limits.max_traversal_results:
                    # Reported only for an object the requester could have had.
                    if not results.truncated and self._readable(neighbor_id, actor, auth):
                        results.truncated = True
                    continue
                neighbor = self._materialize(neighbor_id, actor, auth=auth)
                if neighbor is None:
                    continue
                found += 1
                step = TraversalStep(relation=rel.relation, from_id=step_from, to_id=step_to)
                queue.append((neighbor, path + [step], depth + 1))

        return results

    def _readable(self, object_id: str, actor: Actor, auth: AuthorizationContext | None) -> bool:
        obj = self._store.get(object_id)
        return obj is not None and self._can_read(actor, obj, auth=auth)

    def _materialize(
        self, object_id: str, actor: Actor, *, auth: AuthorizationContext | None = None,
    ) -> GovernedObject | None:
        """The object as this requester may see it, or None."""
        obj = self._store.get(object_id)
        if obj is None or not self._can_read(actor, obj, auth=auth):
            return None
        try:
            if self._materializer is not None and self._context is not None:
                obj = self._materializer.materialize(object_id, self._context, hydrate=True, persist=True)
                if obj is None or not self._can_read(actor, obj, auth=auth):
                    return None
            return self._shaper.object(obj, actor, auth)
        except Exception:
            return None

    def _neighbors(self, object_id: str):
        for rel in self._store.list_for_source(object_id):
            yield rel, rel.target_id, rel.source_id, rel.target_id
        for rel in self._store.list_for_target(object_id):
            yield rel, rel.source_id, rel.target_id, rel.source_id

    def _can_read(
        self,
        actor: Actor,
        obj: GovernedObject,
        *,
        auth: AuthorizationContext | None = None,
    ) -> bool:
        if not self._types.supports_type_version(obj.type, obj.type_version):
            return False
        try:
            type_def = self._types.get(obj.type)
        except KeyError:
            return False
        application = auth.application if auth else None
        mandate = auth.mandate if auth else None
        resolved_mandate = auth.resolved_mandate if auth else None
        purpose = auth.purpose if auth else None
        decision = self._policy.evaluate(
            actor,
            "read",
            obj,
            type_def,
            application=application,
            mandate=mandate,
            resolved_mandate=resolved_mandate,
            purpose=purpose,
        )
        return decision.decision.value == "ALLOW"
