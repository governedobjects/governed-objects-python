# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Runs the README's example verbatim so it stays accurate.

The Python block is taken from README.md as written, run as it is, and what
it prints must equal its ``# ...`` output comments, line for line.
"""
from __future__ import annotations

import re
from pathlib import Path

README = Path(__file__).resolve().parents[2] / "README.md"


def readme_example() -> str:
    blocks = re.findall(r"^```python\n(.*?)^```$", README.read_text(encoding="utf-8"), flags=re.M | re.S)
    assert len(blocks) == 1, "the README must hold exactly one Python example"
    return blocks[0]


def test_readme_example_runs_verbatim_and_prints_its_comments(capsys):
    code = readme_example()
    expected = [line[2:] for line in code.splitlines() if line.startswith("# ")]
    assert len(expected) >= 5, "the example must show its outputs"
    exec(compile(code, str(README), "exec"), {"__name__": "readme_example"})
    assert capsys.readouterr().out.splitlines() == expected
