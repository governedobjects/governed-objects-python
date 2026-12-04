# Changelog

## 0.3.1 (2026-12-04)

Completes the security fixes in 0.3.0; an independent follow-up review found that several applied only to some entry points.

### Security fixes

- Activation of a delegated mandate by an actor other than its principal.
- Constraints of principals in a delegation chain that were not applied.
- Mandate declarations and scope relationships that could be broader than, or inconsistent with, their bounds.
- Replay that could present state its history does not establish, skip an accepted event, or repair relationship history.
- Create input that was not fully validated.
- Initial state and declared relationship types on import, in portable types, in type inheritance and in the conformance adapter.
- Idempotency keys reused for a request with a different precondition or payload.

Found through independent reviews using other AI models, and by follow-up testing.

### Behaviour changes

- Only a mandate's principal can activate it.
- With the built-in policy evaluator, constraints on every principal in a delegation chain apply whenever the mandate is used. A missing constraint handler refuses. A custom policy evaluator must enforce principals' constraints itself.
- A child mandate may not omit purposes or a start time that its parent bounds.
- A mandate's last scope relationship cannot be removed while its scope data declares targets.
- A scoped mandate can create a child whose declared scope is within its own.
- Replay raises `ReplayRefused` for an object without accepted history, when the reducer yields no state for any accepted event, and for relationship history that repeats an addition or removes an absent relationship.
- Create requires a non-empty string identity; a refusal on that ground records no audit row. Provider registration and import require one too.
- Relationship entries require a non-empty string type and target, and a string target type if given. Malformed input returns `RELATIONSHIP_INVALID` instead of raising.
- `CreateObject` accepts single-pass iterables and keeps all their entries.
- Import refuses a creation outside the type's initial state, and undeclared relationship types.
- Portable types start in `lifecycle.initial`. An undeclared initial state is refused when a type is built, registered or loaded; a lifecycle with no states raises `PortableTypeError`.
- A subtype cannot widen its parent's relationship types. Registration inherits them; `types.get` may then return a copy of the registered object.
- Changing `expected_version` under the same idempotency key is refused. With a key, payloads must be JSON-native: non-string keys, tuples, sets, bytes, NaN and subclasses of built-in types are refused.
- Conformance adapter: honours a fixture's `initial` state and `relationship_types`.

### Upgrade notes

- Import refusal: exports containing a creation outside the initial state, or an undeclared relationship type, no longer import. This includes objects that 0.3.0 itself accepted by import. There is no migration path (`0.x`).
- Idempotency refusal: a retry spanning the upgrade, of a request that carried both an idempotency key and `expected_version`, is refused as `IDEMPOTENCY_KEY_REUSED`. Nothing is applied twice.
- A stored child mandate that omits purposes or a start time that its parent bounds still resolves with the parent's bounds, but cannot be activated or have its relationships changed. Revoke and reissue it.
- YAML types that widen their parent's relationship types no longer load.
- Custom reducers must return the object, not `None`, for an event that leaves it unchanged, because replay now refuses a declined event.
- A subclass of `CapabilityPolicyEvaluator` that overrides `evaluate` must accept the new `delegated_scope` keyword argument.

## 0.3.0 (2026-12-04)

### Security fixes

- Relationships attached to another object at creation.
- Mandate creation, delegation-chain narrowing, and changes to a mandate's lineage after creation.
- Initial state at creation.
- Result content returned to callers without read authority.
- Idempotency keys crossing callers.
- Replay of object types that have no way to reconstruct state from history.
- Declared relationship types that were not enforced.

Found through independent reviews using other AI models, and by follow-up testing.

### Behaviour changes

- Creation is limited to the initial state. A create request for another state is refused.
- A create request is refused if it names relationships whose source is not the new object, or repeats a relationship.
- Declared relationship types are enforced on create and on add. A type that declares none still accepts any.
- A mandate's principal must be the creating actor, and a mandate created under another mandate must name it as its parent. A child mandate may not omit a scope or end time that its parent bounds.
- A mandate's parent, principal and delegate are fixed after creation. Relationship changes may only narrow its scope, and a concurrent change can return a conflict.
- A delegated capability stays effective only while every principal in the chain still holds it.
- Revoking a mandate requires an explicit actor.
- A caller without read authority receives a minimal receipt for an accepted command. A caller with read authority receives the same content a read would return to it.
- Idempotency keys apply per object and actor. Reusing a key for a different request is refused.
- Replay raises `ReplayRefused` for a type that has no reducer.
- Conformance adapter: lifecycle actions are named after their target states, and update, add-relationship and remove-relationship are separate capabilities.

### Upgrade notes

- Idempotency receipts from 0.2.x are never replayed, so a retry spanning the upgrade is evaluated again. Send an expected version to make a repeat conflict instead.
- Before 0.3.0, a mandate's `derived_from` link could be removed. Check mandate histories for such removals, and revoke and recreate affected mandates.
