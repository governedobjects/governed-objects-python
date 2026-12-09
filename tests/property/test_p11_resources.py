# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Threat-model property P11: one caller cannot make memory, storage or
response time grow without bound. Cost is counted, never timed."""
from dataclasses import replace

import pytest

from governed_objects.domain.command import TransitionState
from governed_objects.domain.models import Actor, ActorType, Decision, Relationship
from governed_objects.interchange.artifact import decode_artifact
from governed_objects.interchange.importer import ImportRefused, ImportRelationship, _check_limits
from governed_objects.limits import Limits
from tests.property.test_p5_p6_p9_validity import valid_bundle
from tests.property.world import World

LIMIT = "IMPORT_LIMIT_EXCEEDED"


@pytest.fixture
def world():
    world = World(governed=True)
    yield world
    world.close()


def connect(world, source, target):
    world.store.add(Relationship(source_id=source, relation="near", target_id=target))


def loads(world):
    seen = []
    original = world.adapter.load

    def counting(obj, context):
        seen.append(obj.id)
        return original(obj, context)

    world.adapter.load = counting
    return seen


def test_p11_traversal_materializes_each_object_once(world):
    names = [f"c{i}" for i in range(10)]
    for name in names:
        world.create(name)
    for i, source in enumerate(names):
        for target in names[i + 1:]:
            connect(world, source, target)
    seen = loads(world)
    results = world.runtime.traverse(world.owner, "c0", max_depth=3)
    assert sorted(r.object.id for r in results) == names
    assert sorted(seen) == names


def test_p11_traversal_depth_is_capped(world):
    for i in range(60):
        world.create(f"n{i}")
        if i:
            connect(world, f"n{i - 1}", f"n{i}")
    results = world.runtime.traverse(world.owner, "n0", max_depth=10**9)
    assert max(r.depth for r in results) == 32


def test_p11_denials_do_not_grow_the_object_ledger(world):
    world.create("d", {"public": "p"})
    stranger = Actor(id="stranger", type=ActorType.SERVICE)
    ledger = world.store.dump_tables()["events"]
    for _ in range(1100):
        result = world.runtime.execute(TransitionState("d", "finish"), actor=stranger)
        assert result.decision == Decision.DENY
    assert world.store.dump_tables()["events"] == ledger
    assert len(world.runtime.history("d")) <= 1 + 1000
    assert [e.action for e in world.runtime.accepted_history("d")] == ["create"]


class Counted(str):
    comparisons = 0

    def __eq__(self, other):
        Counted.comparisons += 1
        return str.__eq__(self, other)

    __hash__ = str.__hash__


def comparisons(world, bundle):
    Counted.comparisons = 0
    with pytest.raises(ImportRefused):
        world.runtime.import_interchange_bundle(bundle, actor=world.owner)
    return Counted.comparisons


def many_objects(count):
    template = valid_bundle()
    obj = template.objects[0]
    # No history, so the import is refused only after the whole-bundle checks.
    objects = tuple(replace(obj, canonical_identity=Counted(f"o{i}"), relationships=(), history=())
                    for i in range(count))
    return replace(template, objects=objects)


def many_relationships(count):
    template = valid_bundle()
    obj = template.objects[0]
    relationships = tuple(ImportRelationship("t", "near", Counted(f"x{i}")) for i in range(count))
    return replace(template, objects=(replace(obj, relationships=relationships, history=()),))


@pytest.mark.parametrize("build", [many_objects, many_relationships])
def test_p11_import_duplicate_checks_grow_linearly(world, build):
    small, large = comparisons(world, build(200)), comparisons(world, build(1600))
    assert large <= 16 * max(small, 200)


def refused(world, bundle):
    with pytest.raises(ImportRefused) as raised:
        world.runtime.import_interchange_bundle(bundle, actor=world.owner)
    assert world.store.list_all() == []
    return raised.value


def test_p11_a_bundle_with_too_many_objects_is_refused(world):
    assert refused(world, many_objects(10_001)).code == LIMIT


def test_p11_an_object_with_too_long_a_history_is_refused(world):
    template = valid_bundle()
    obj = template.objects[0]
    history = obj.history[:1] * 100_001
    assert refused(world, replace(template, objects=(replace(obj, history=history),))).code == LIMIT


def test_p11_an_object_with_too_many_relationship_entries_is_refused(world):
    template = valid_bundle()
    obj = template.objects[0]
    relationships = obj.relationships[:1] * 200_001
    assert refused(world, replace(template, objects=(replace(obj, relationships=relationships),))).code == LIMIT


def test_p11_a_bundle_holding_too_many_bytes_is_refused(world):
    template = valid_bundle()
    obj = template.objects[0]
    state = {**obj.accepted_state, "title": "t" * (32 << 20)}
    assert refused(world, replace(template, objects=(replace(obj, accepted_state=state),))).code == LIMIT


@pytest.mark.parametrize("text", [
    "[" * 100_000 + "]" * 100_000,
    "[" * 65 + "]" * 65,
    '"' + "x" * (32 << 20) + '"',
    "[" + "0," * 2_000_000 + "0]",
], ids=["very-deep", "one-level-too-deep", "too-long", "too-many-values"])
def test_p11_oversize_artifact_text_is_refused_by_name(text):
    with pytest.raises(ImportRefused) as raised:
        decode_artifact(text)
    assert raised.value.code == LIMIT


# --- the bounds themselves -----------------------------------------------------

def test_p11_defaults_and_host_settings():
    limits = Limits()
    assert (limits.max_objects, limits.max_events_per_object, limits.max_relationship_entries_per_object,
            limits.max_bundle_bytes, limits.max_artifact_values, limits.max_artifact_depth,
            limits.max_artifact_containers) == (10_000, 100_000, 200_000, 32 << 20, 2_000_000, 64, 500_000)
    assert (limits.max_traversal_depth, limits.max_traversal_results, limits.max_traversal_objects,
            limits.max_audit_records_per_object, limits.max_audit_records) == (32, 10_000, 50_000, 1_000, 100_000)
    assert Limits(max_objects=0, max_artifact_depth=-3) == limits


def bundle_bytes():
    """The size of valid_bundle() as the limit counts it."""
    low, high = 0, 100_000
    while low + 1 < high:
        middle = (low + high) // 2
        try:
            _check_limits(valid_bundle(), Limits(max_bundle_bytes=middle))
            high = middle
        except ImportRefused:
            low = middle
    return high


@pytest.mark.parametrize("name, size", [
    ("max_events_per_object", lambda: len(valid_bundle().objects[0].history)),
    ("max_relationship_entries_per_object", lambda: sum(
        len(o.relationships) + sum(len(e.baseline_relationships or ()) + (e.relationship is not None)
                                   for e in o.history) for o in valid_bundle().objects[:1])),
    ("max_bundle_bytes", bundle_bytes),
])
def test_p11_a_bundle_limit_holds_at_its_boundary(name, size):
    exact = size()
    assert exact > 1
    _check_limits(valid_bundle(), Limits(**{name: exact}))
    with pytest.raises(ImportRefused) as raised:
        _check_limits(valid_bundle(), Limits(**{name: exact - 1}))
    assert raised.value.code == LIMIT and name in raised.value.message


def test_p11_the_object_limit_holds_at_its_boundary():
    _check_limits(many_objects(3), Limits(max_objects=3))
    with pytest.raises(ImportRefused) as raised:
        _check_limits(many_objects(3), Limits(max_objects=2))
    assert "max_objects" in raised.value.message


def test_p4_p11_limits_are_not_reported_without_the_import_grant(world):
    with pytest.raises(ImportRefused) as raised:
        world.runtime.import_interchange_bundle(
            many_objects(10_001), actor=Actor(id="x", type=ActorType.SERVICE))
    assert raised.value.code == "AUTHORIZATION_DENIED"


# {"a":["b",1,true,null,{}]} holds 7 values, 3 objects and lists, 3 levels.
SHAPE = '{ "a" : ["b\\"]{", 1, true, null, {}] }'


@pytest.mark.parametrize("name, exact", [
    ("max_artifact_values", 7), ("max_artifact_containers", 3), ("max_artifact_depth", 3),
    ("max_bundle_bytes", len(SHAPE)),
])
def test_p11_an_artifact_limit_holds_at_its_boundary(name, exact):
    with pytest.raises(ImportRefused) as raised:
        decode_artifact(SHAPE, limits=Limits(**{name: exact}))
    assert raised.value.code != LIMIT  # decoded, then refused as no artifact
    with pytest.raises(ImportRefused) as raised:
        decode_artifact(SHAPE, limits=Limits(**{name: exact - 1}))
    assert raised.value.code == LIMIT and name in raised.value.message


def test_p11_too_many_objects_and_lists_are_refused_at_the_default():
    with pytest.raises(ImportRefused) as raised:
        decode_artifact("[" + "[]," * 500_000 + "[]]")
    assert raised.value.code == LIMIT and "max_artifact_containers" in raised.value.message


@pytest.mark.parametrize("text", [b'{"a":"\xff"}', '{"a":"\ud800"}'], ids=["bytes", "text"])
def test_p5_artifact_text_that_is_not_utf8_is_refused(text):
    with pytest.raises(ImportRefused) as raised:
        decode_artifact(text)
    assert raised.value.code == "MALFORMED_ARTIFACT" and "UTF-8" in raised.value.message


@pytest.mark.parametrize("escaped, refused", [
    (r"\ud800", True), (r"\udc00", True), (r"\ud800x", True), (r"\ud800\u0041", True),
    (r"\ud83d\ude00", False), (r"\\ud800", False), (r"\u00e9", False), (r"\\\ud800", True),
])
def test_p5_half_a_surrogate_pair_is_refused(escaped, refused):
    with pytest.raises(ImportRefused) as raised:
        decode_artifact('{"a":"' + escaped + '"}')
    assert ("surrogate" in raised.value.message) is refused


def chain(world, length):
    for i in range(length):
        world.create(f"n{i}")
        if i:
            connect(world, f"n{i - 1}", f"n{i}")


@pytest.mark.parametrize("limit, length, truncated", [
    ({"max_traversal_depth": 3}, 4, False), ({"max_traversal_depth": 3}, 5, True),
    ({"max_traversal_results": 4}, 4, False), ({"max_traversal_results": 4}, 5, True),
    ({"max_traversal_objects": 4}, 4, False), ({"max_traversal_objects": 4}, 5, True),
])
def test_p11_a_traversal_cut_off_by_a_limit_says_so(world, limit, length, truncated):
    chain(world, length)
    world.runtime._traversal._limits = Limits(**limit)
    results = world.runtime.traverse(world.owner, "n0", max_depth=100)
    assert (len(results), results.truncated) == (4, truncated)


def test_p11_the_depth_the_caller_asked_for_is_not_a_cut_off(world):
    chain(world, 5)
    results = world.runtime.traverse(world.owner, "n0", max_depth=2)
    assert (len(results), results.truncated) == (3, False)


@pytest.mark.parametrize("limit", ["max_traversal_depth", "max_traversal_results"])
def test_p4_the_cut_off_flag_says_nothing_about_unreadable_objects(world, limit):
    chain(world, 2)
    connect(world, "n1", "absent")  # nothing the requester could have had
    world.runtime._traversal._limits = Limits(**{limit: 1 if limit == "max_traversal_depth" else 2})
    assert world.runtime.traverse(world.owner, "n0", max_depth=100).truncated is False
