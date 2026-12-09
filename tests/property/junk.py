# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Values no well-formed request carries."""
from hypothesis import strategies as st


class _Deep(list):
    """A list nested beyond any recursion limit, with a printable label."""

    def _repr_pretty_(self, printer, cycle):
        printer.text("<deeply nested list>")

    def __repr__(self):
        return "<deeply nested list>"


def _nested(depth: int) -> list:
    value: list = []
    for _ in range(depth):
        value = [value]
    return _Deep([value])


# Built on draw: neither value has a printable representation of its own.
huge = st.sampled_from([1, -1]).map(lambda sign: sign * 10**5000)
deep = st.just(5000).map(_nested)

scalars = st.one_of(
    st.none(), st.booleans(), st.integers(), st.sampled_from([2**63, -(2**63) - 1]), huge, deep,
    st.floats(allow_nan=True, allow_infinity=True), st.text(max_size=8),
    st.sampled_from(["", " ", "\x00", "\ud800", "a\udfffb", "\u202e", "\u00e9", "e\u0301", "x" * 100_000]),
    st.binary(max_size=4),
    st.sampled_from([(), (1, 2), frozenset()]),
    st.builds(object), st.builds(set),
)
junk = st.recursive(
    scalars,
    lambda inner: st.lists(inner, max_size=3) | st.dictionaries(st.text(max_size=4), inner, max_size=3)
    | st.dictionaries(st.integers(), inner, min_size=1, max_size=2),
    max_leaves=8,
)
