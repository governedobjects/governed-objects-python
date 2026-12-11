# Changelog

## 0.4.1 (2026-12-11)

### Fixed

- Reading or transitioning an object whose type has no registered adapter raised `KeyError`. It now runs with no domain rules, as create already did. Authorization, lifecycle, read rules and history are unchanged. Queries, related-object lists and traversal, which left such objects out, now include them for requesters who may read them.

Found through an independent review using another AI model.

### README

- The example now shows a read, a refused read and a transition.

### Upgrade notes

- `AdapterRegistry.resolve` no longer raises `KeyError`: for a type with no registered adapter it returns an adapter with no domain rules. `AdapterRegistry.for_type` still returns `None`.

## 0.4.0 (2026-12-09)

Hardening release: enforcement points, read rules, restoration governance, transactions and resource limits, with property and fuzz testing.

### Security fixes

- Field read rules and mandate or application limits not applied on every read path.
- Denials that told a requester without read authority something about the object.
- Import and restoration not evaluated by policy, and restored objects not rechecked against governance.
- Domain adapter results, repair and a relationship helper that could change state outside the governed rules.
- Malformed commands, contexts and mandate declarations that were not refused.
- Concurrent changes that could repeat an external effect or overwrite each other.
- Import, decoding, traversal and denial records without bounds.
- Text that is not valid Unicode.
- A withheld lifecycle state reflected in query and read results.
- Closed exports that were not checked for closure.
- History reads that showed the records of other requesters' refused requests.
- Traversal and artifact decoding that could use more than their limits suggest.

Found through independent reviews using other AI models, and through property-based and fuzz testing.

### Behaviour changes

Denials:

- A requester that may not read the target now gets the same `AUTHORIZATION_DENIED` / `READ_NOT_AUTHORIZED` for any policy refusal of add relationship, remove relationship, transition, state change or domain action. Readers still get the specific reason.
- A read with every field withheld returns `AUTHORIZATION_DENIED` / `READ_NOT_AUTHORIZED`.

Reads:

- Type `field_access` is enforced on every read path, using the authority in effect (actor, mandate chain and application). Subtypes inherit parent rules and can only add restrictions.
- Custom read filters receive an actor with narrowed capabilities.
- Export refuses an object when any field it must carry, current or historical, is unreadable.
- `materialize` with an actor is a governed read. Agent session and tool history are governed.
- Which fields are withheld follows from the type and the request, not from which fields the object holds. A read that withholds a field and has no data to return is refused.
- `read_history`, agent session history and `get_history` return accepted changes only.
- A `state=` query filter does not match an object whose lifecycle state the requester may not read, and now applies without `object_type`.
- With `object_type`, a `state=` query does not look up or load objects of a type whose lifecycle state the requester may not read.
- A query filter that is not a Unicode string raises `QueryRefused` (a `ValueError`, code `SCHEMA_INVALID`).
- A read result's event does not carry a withheld lifecycle state.
- `closed=True` export refuses (`BUNDLE_CLOSURE_VIOLATED`) unless every current relationship target is selected.

Writes, repair and restoration:

- Repair is limited to canonical-authoritative fields, or fields whose latest review kept the canonical value.
- `RelationshipSyncService.add_local_relationship` is removed.
- A domain adapter cannot return a different object.
- An adapter result's `policy`, `contract`, `storage_ref` and relationship metadata are checked like its data. A provider view holding a value with no JSON form is not kept.
- A domain adapter's result must be in the declared target state, match the type's schema or portable data rules, and hold only JSON values (`ADAPTER_RESULT_INVALID`).
- A portable state action with a non-object `set` is refused.
- A direct import entry with contradictory content is `MALFORMED_ARTIFACT`.
- Observation commits recheck the governance reference.
- Import is evaluated by the policy evaluator; a scoped mandate cannot import.
- Restored objects whose governance reference no longer resolves refuse governed operations, observations and repair.
- Malformed commands and contexts, and a non-integer `expected_version`, are refused.
- Direct mandate creation needs `scoped_to` links for declared scope targets. A child mandate cannot widen an empty purpose intersection.

Concurrency:

- A change first reserves the object. Another writer waits (`contention_wait_seconds`, default 5), then gets `CONFLICT`. A reservation lasts `lease_seconds` (default 60). Both are settable.
- An unconditional transition that overlaps another change is judged against the newer state and may be accepted. Conditional requests conflict as before.
- Overlapping identical relationship changes give one accepted change and one no-op. Overlapping retries with one idempotency key run the effect once.
- Authority revoked while a change is in progress now refuses it.
- `uncommitted_changes()` lists changes that reached or may have reached a backing system without being committed.
- `detach_provider` returns the object as it is now.

Limits:

- Import limits match the Go runtime: `max_objects`, `max_events_per_object`, `max_relationship_entries_per_object`, `max_bundle_bytes` and the three artifact limits. Over them: `IMPORT_LIMIT_EXCEEDED`.
- `traverse` caps depth, results and objects examined, and signals a cut-off with `truncated`.
- The objects-examined limit applies to every object a traversal looks at.
- Once the objects-examined limit has cut a traversal off, it looks up no further relationships.
- `Limits` refuses values that are not finite (`ValueError`).
- Decoding an artifact with heavily escaped strings no longer uses memory far beyond its size.
- A type whose `extends` is cyclic no longer recurses.

Denial records:

- Records of refused and conflicting requests are kept in a new table, capped per object and in total. Overflow is visible (`audit.overflow` in `history()`, and `audit_records_dropped()`). More denials are recorded than before, reads included.

Text:

- Strings that are not valid Unicode are refused on writes and on import, and in type definitions (`ValueError`). Export refuses rather than repairs.
- This includes an importing actor, a governance reference and configuration (`ValueError` at construction), and provider observations.

### Upgrade notes

- **Do not run old and new versions against one database file.** An old version does not respect reservations and does not see the new denial records.
- **Reading the cause of a denial.** Hosts, including agent hosts, read it in trusted code from `runtime.history(object_id)`: the `DENY` record's `details['deny_reason']` and `reason`. Keep the cause out of that requester's tool results and model context. Decisions to retry, escalate or renew a mandate belong in host code.
- **Some denials record no cause:** refused exports and imports; `materialize` with an actor returning nothing; objects left out by `query`, `related` and `traverse`; refused observations and repairs (some appear in their own records); malformed commands naming no stored object. Records beyond the caps are dropped.
- If an adapter or provider call can take more than 60 seconds, set a longer `lease_seconds`, or its change cannot be committed.
- A crash after an external effect leaves no canonical record. A retry may repeat the effect.
- Tools that read denial rows directly from the `events` table must read `audit_events` too, or use `history()`. Wrappers around, or replacements of, `SQLiteStore` need its new methods.
- To read a protected field through an application or mandate, the capability must be listed on the application and on every mandate in the chain.
- Export needs a requester with read authority over every field.
- Changing a governance reference blocks objects restored under the old one until it resolves again. There is no rebind operation.
- To keep pushing a field to a provider with repair, mark it `CANONICAL_AUTHORITATIVE`.
- Pass `limits=runtime.limits` to `decode_artifact` to apply raised limits. Authorize the uploader before decoding.
- A traversal cut off by the objects-examined limit can hint that a readable object has very many neighbours.
- Data stored by an earlier release with invalid text is not searched for or repaired. An object holding it may refuse changes and export, and may have no repair inside the runtime.
- Authority may be evaluated more than once for one change.
- A read reports `partial read` wherever a field rule keeps a requested field from the requester, whether or not the object holds that field, and is refused if it then has no data to return.
- Python 3.11.4 or later is required (was 3.11).
- **History:** code that read denials, conflicts, reads or `audit.overflow` from `read_history` must use the trusted `history()`. History written by an old release without accepted-history positions no longer appears in `read_history`.
- **Adapters:** results are held to the declared schema even where the adapter's own `validate_create` is looser (create still asks only the adapter). An object that already breaks the schema can only take an adapter change that repairs it.
- A requester that cannot read lifecycle state gets no results for any `state=` filter.
- For a closed export, select every target, or pass `closed=False`.
- `truncated` may now be set where unreadable neighbours fill the objects limit at the depth or result limit.
- `Limits` and `TypeScopedGovernance` can raise `ValueError` at construction.
- A provider observation holding invalid text, or a value with no JSON form (for example a non-finite number, a date or a non-string key), is dropped silently; the previous observation, if any, stays.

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
