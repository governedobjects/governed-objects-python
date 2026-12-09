# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""P11: the scan that bounds an artifact before it is decoded keeps nothing per
character of a string. What it allocates is counted by the interpreter's own
allocator, so the figure does not depend on the machine's load or memory."""
from __future__ import annotations

import tracemalloc

import pytest

from governed_objects.interchange.artifact import _check_shape
from governed_objects.limits import Limits

REPEATS = 200_000


def _allocated(text: str) -> int:
    """Peak bytes allocated while scanning, the text itself not counted."""
    _check_shape('["warm\\n"]', Limits())
    tracemalloc.start()
    try:
        _check_shape(text, Limits())
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


@pytest.mark.parametrize("unit", ["\\n", '\\"', "\\\\", "\\u0041", "a\\n", "\\ud83d\\ude00"])
@pytest.mark.parametrize("closed", [True, False])
def test_p11_scanning_a_string_full_of_escapes_allocates_no_per_escape_state(unit, closed):
    body = unit * REPEATS
    text = '["' + body + ('"]' if closed else "")
    # The matched token may be copied once; nothing else grows with it.
    assert _allocated(text) < len(text) + 64 * 1024
