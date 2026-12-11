# Governed Objects Python runtime

Governed Objects is a policy-aware primitive for organizational assets: every
object has a declarative type, a canonical state, and an accepted-history
log, and every create/read/action goes through an explicit capability check
before it is accepted. This package is the Python reference runtime. See the
[specification](https://github.com/governedobjects/governed-objects-spec) and
the [conformance suite](https://github.com/governedobjects/governed-objects-conformance)
for the normative rules this runtime implements and tests against.

## Status

Experimental, version 0.4.1, `0.x`. This is not a production product,
conformance certification, or interoperability approval. It targets
specification revision `draft2.2` and self-reports 76/0/2/0 (pass/not
applicable/not executable/fail) against Core conformance suite 0.3.0 for that revision;
see the conformance adapter below to reproduce that result yourself. The
suite's own claim text for that run:

> Implementation "governed-objects-python" version "0.4.1" passes the Governed
> Objects Conformance Suite 0.3.0 for v0alpha1 draft2.2 Core (self-attested;
> not certified). Not executed by suite 0.3.0: D22-CON-001, D22-CS4-003.
> Conditional capabilities claimed: create_with_relationships,
> governance_reconfiguration, mutable_objects, relationship_add,
> relationship_remove, replay, restart, restoration,
> semantic_portability_view, type_version_exposed, unconditional_mutation.

## Install

```sh
pip install governed-objects
```

### From a source checkout

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install .
```

Requires Python >=3.11.4. The distribution name is `governed-objects`; the
import package is `governed_objects`. The version is defined once, in
`pyproject.toml`, and exposed as `governed_objects.__version__`.

## Example

Defining a type, then creating, reading and archiving an object, with a
stranger denied a read and a create. No adapter is registered (`adapters=[]`),
so the type runs with no domain rules beyond its declaration:

```python
from pathlib import Path

from governed_objects.applications.registry import ApplicationRegistry
from governed_objects.domain.command import CreateObject, ReadObject, TransitionState
from governed_objects.domain.models import Actor, ActorType
from governed_objects.persistence.sqlite import SQLiteStore
from governed_objects.providers.registry import ProviderRegistry
from governed_objects.runtime.runtime import GovernedObjectRuntime
from governed_objects.types.extensions import TypeExtensionRegistry
from governed_objects.types.registry import TypeRegistry
from governed_objects.types.schema import FieldSchema, ObjectTypeDefinition

types = TypeRegistry()
types.register(ObjectTypeDefinition(
    kind="example.widget", initial_state="active",
    states={"active": {"transitions": {"archive": "archived"}}, "archived": {}},
    fields={"label": FieldSchema(type="string", required=True)},
    actions={
        "create": {"requires": ["widget.create"]},
        "archive": {"requires": ["widget.archive"]},
    },
    read_requires=["widget.read"],
))

store = SQLiteStore(Path(":memory:"))
runtime = GovernedObjectRuntime.configured(
    store=store, type_registry=types, adapters=[],
    extension_registry=TypeExtensionRegistry(), providers=ProviderRegistry(),
    application_registry=ApplicationRegistry(),
)

writer = Actor(id="writer", type=ActorType.SERVICE,
               capabilities=["widget.create", "widget.read", "widget.archive"])
result = runtime.execute(CreateObject("w-1", "example.widget", {"label": "first"}), actor=writer)
print("accepted create:", result.decision, result.object_version)
# accepted create: ALLOW 1

result = runtime.execute(ReadObject("w-1"), actor=writer)
print("accepted read:", result.decision, result.data)
# accepted read: ALLOW {'label': 'first'}

stranger = Actor(id="stranger", type=ActorType.SERVICE)
result = runtime.execute(ReadObject("w-1"), actor=stranger)
print("denied read:", result.decision, result.deny_reason)
# denied read: DENY READ_NOT_AUTHORIZED

result = runtime.execute(CreateObject("w-2", "example.widget", {"label": "second"}), actor=stranger)
print("denied create:", result.decision, result.deny_reason)
# denied create: DENY ACTOR_CAPABILITY_MISSING

result = runtime.execute(TransitionState("w-1", "archive"), actor=writer)
print("accepted transition:", result.decision, result.new_state, result.object_version)
# accepted transition: ALLOW archived 2

store.close()
```

A type opens an action or a read to every actor only with an explicit
`open: true` marker on the action (or `read_open: true` on the type) — an
action or read with no declared capabilities and no such marker denies every
actor, as above.

## Running the tests and the conformance adapter

```sh
pip install '.[dev]'
pytest
```

The full test run takes several minutes. `uv.lock` is provided for `uv`
users (`uv sync --extra dev`); it is optional.

The conformance adapter under `conformance-adapter/` speaks the suite's
adapter protocol on stdin/stdout. The runner is in the
[`governed-objects-conformance`](https://github.com/governedobjects/governed-objects-conformance)
repository. Run these commands from the root of that repository, with the
adapter path pointing into this checkout:

```sh
python -m runner --adapter-command "path/to/governed-objects-python/conformance-adapter/launch.sh" --output-dir results-python
python -m runner --verify-bundle results-python
```

The adapter runs the source in this checkout; the interpreter only needs
`pydantic` and `pyyaml`. Set `CONFORMANCE_PYTHON` to an interpreter that has
them if it differs from `python3` on `PATH`. An activated virtual environment
from the install step above already satisfies this.

Tested on Linux. macOS is expected to work but is untested. On Windows, use
WSL. The adapters are `bash` scripts.

## Concurrency

A change to an existing object first reserves that object, so a second writer
to it, in this process or another using the same database file, waits. Reads
and changes to other objects are not held up. Authority, the expected Object
Version and the reservation are checked again in the transaction that commits.

A writer that waits longer than `contention_wait_seconds` (default 5) gets
`CONFLICT`; retry it. A requester that may read the object sees no
`conflict_reason` and a reason saying another change is in progress. A
reservation lasts `lease_seconds` (default 60).

Provider replacement and repair reserve the object too.
`replace_provider` raises `ProviderConflict` if it cannot, `apply_repair`
returns `CANONICAL_CONFLICT`, and an observation or review resolution is
refused with `CANONICAL_CHANGED`.

## Resource limits

Pass `limits=Limits(...)` (`governed_objects.limits`) to the runtime. Zero or
less selects the default; there is no unlimited setting, and an infinite or
NaN value raises `ValueError`.

| Limit | Default | Over it |
| --- | --- | --- |
| `max_objects` | 10,000 per bundle | `IMPORT_LIMIT_EXCEEDED` |
| `max_events_per_object` | 100,000 | `IMPORT_LIMIT_EXCEEDED` |
| `max_relationship_entries_per_object` | 200,000 | `IMPORT_LIMIT_EXCEEDED` |
| `max_bundle_bytes` | 32 MiB | `IMPORT_LIMIT_EXCEEDED` |
| `max_artifact_values` | 2,000,000 | `IMPORT_LIMIT_EXCEEDED` |
| `max_artifact_containers` | 500,000 objects and lists | `IMPORT_LIMIT_EXCEEDED` |
| `max_artifact_depth` | 64 | `IMPORT_LIMIT_EXCEEDED` |
| `max_traversal_depth` | 32 | result has `truncated` set |
| `max_traversal_results` | 10,000 | result has `truncated` set |
| `max_traversal_objects` | 50,000 examined | result has `truncated` set |
| `max_audit_records_per_object` | 1,000 | oldest dropped and counted |
| `max_audit_records` | 100,000 | oldest dropped and counted |

Text must be valid Unicode. A string holding half a surrogate pair is refused:
in a command as `SEMANTICALLY_INVALID`, in artifact text as
`MALFORMED_ARTIFACT`. A type definition holding one is not registered
(`ValueError`). An earlier release may have stored one: a transition,
observation or review that would copy it into history is refused, and export
refuses the object.

`decode_artifact` applies the defaults unless given `limits=runtime.limits`.
Authorize the uploader before decoding: the import grant is checked only
afterwards. Check `truncated` on every `traverse` result you treat as complete.

Records of refused and conflicting requests are kept apart from accepted
history. `history()` returns both; when records have been dropped it includes
an `audit.overflow` entry, and `audit_records_dropped()` gives the totals.
Requests naming no stored object are recorded under the empty identity, except
creates refused by policy or validation, which are recorded under the identity
they asked for.

## Known limits

- Experimental, `0.x`: no production, conformance-certification or
  interoperability claim.
- The following public methods change or read canonical state without a
  policy check and are for trusted integration code, not untrusted callers:
  `resolve_review`, `replay`, `detach_provider`, `replace_provider`,
  `apply_repair`, `ingest_observation`, registration, `get_object`,
  `history`, `accepted_history`, `canonical_relationships`, and `materialize`
  without an actor. `read_history` is the governed form of
  `accepted_history`: accepted changes only, without the records of reads,
  refusals and conflicts that `history` also returns.
  Capabilities for every policy check
  are taken from the `Actor` object the caller passes in; the runtime does
  not authenticate actors itself.
- `governed_objects.agent.session` and `governed_objects.llm` are shipped for
  experimental optional use, not a model-provider integration or a default
  service; they accept a caller-supplied `ReasoningModel` and install no
  provider SDK or live model call.
- `governed_objects.interchange` (artifact export/import, PRC) is a
  provisional, representation-limited, non-normative experiment, not an
  official wire standard.
- Revoking a delegated mandate, or narrowing it, is governed by capability
  and is not restricted to the mandate's principal: any actor holding the
  required capability can do it.
- A delegate that creates a child mandate while acting under a mandate
  activates it as themselves, as its principal, without naming a mandate on
  the activation. A scoped parent mandate does not cover the child object, so
  activating under it is refused.
- The built-in `CapabilityPolicyEvaluator` applies the constraints of every
  principal in a delegation chain. A custom policy evaluator must enforce
  principals' constraints itself.
- Each accepted change is one SQLite transaction. This does not cover
  multi-store or distributed-transaction guarantees.
- A change that reaches a backing system (`adapter_execute`, `apply_patch`,
  `create_from_canonical`) is not atomic with it. If the process dies, the
  commit fails or the commit is refused after the backing system has been
  changed, that change stays there and nothing is recorded in Canonical
  History. `uncommitted_changes()` lists the cases the runtime knows of,
  including a reservation whose process died; for those it cannot say whether
  the backing system was changed. A retry may repeat the effect unless the
  backing system recognises it. An adapter that reports failure is taken to
  have changed nothing. The runtime does not trim this list.
- An adapter or provider call that runs longer than `lease_seconds` loses the
  right to commit, and another writer may then call the backing system while
  it is still running.
- No audit record is written for refused exports and imports, for
  `materialize` with an actor returning nothing, for objects that `query`,
  `related` and `traverse` leave out, for refused observations and provider
  repairs (some of these appear in the observation and repair records), or for
  malformed commands that name no stored object.
- Audit records are bounded, so someone who can cause enough refusals can push
  older records out, including other actors'. The number dropped is kept.
- The records of accepted reads, `query` and `related` results and the
  observation, repair and receipt tables are not bounded.
- Audit records that an earlier release stored with accepted history are left
  where they are.
- An imported object whose Object Version is near the largest representable
  value accepts few or no further changes.
- `traverse` counts every neighbour it examines, readable or not, against
  `max_traversal_objects`. A result cut off by that limit can therefore tell a
  requester that objects it can read have very many neighbours, some of them
  unreadable or absent. It reveals no identity or content.
- When every field of an object is withheld, `ReadObject` refuses it, but
  `query`, `related`, `traverse` and `materialize` still return it with empty
  data, including its type and version, and its state unless that is
  protected.
- The default read filter, which portable types use, does not narrow a read
  to the requested `fields`: every field the requester may read is returned.
- `Limits` accepts finite non-integer values for limits that count things.
- A directly constructed `ImportBundle` that creates an object without a
  relationship baseline is accepted, which the Go runtime refuses. Encoded
  artifacts are treated alike.
- Decoding an artifact within the limits can still use many times its size in
  memory. The most found at the default limits was about 530 MiB, some 17
  times `max_bundle_bytes`, in one set of measurements. This is not a proven
  bound. A host that decodes untrusted artifacts should lower the limits to
  what it expects and bound how many it decodes at once.
- Relationships that an adapter or provider proposes are stored as provider
  relationships and are not checked against the type's declared relationship
  types.
- Some malformed results from an adapter or provider are not refused cleanly:
  they raise an error and record an unknown effect in `uncommitted_changes()`.
  Provider data that is not an object can be stored, and governed reads of that
  object then fail.
- The `object_types` argument of `query` is not fully checked. A `None` entry
  widens the query to all types, still subject to authorization. A value that
  is not a list raises `TypeError` rather than `QueryRefused`, and a bare
  string matches nothing.
- Query/traversal/delegation/provider/agent features and the conformance
  adapter are implementation-specific; this is not a cross-runtime wire
  protocol.

## License

This runtime is licensed under Apache 2.0; see [LICENSE](https://github.com/governedobjects/governed-objects-python/blob/main/LICENSE), [NOTICE](https://github.com/governedobjects/governed-objects-python/blob/main/NOTICE) and
[LICENSING.md](https://github.com/governedobjects/governed-objects-python/blob/main/LICENSING.md). Contribution terms are in [CONTRIBUTING.md](https://github.com/governedobjects/governed-objects-python/blob/main/CONTRIBUTING.md).
Report security issues as described in [SECURITY.md](https://github.com/governedobjects/governed-objects-python/blob/main/SECURITY.md).
