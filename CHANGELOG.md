# Changelog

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
