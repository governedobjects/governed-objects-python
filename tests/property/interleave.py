# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Deterministic interleaving: run a competing request at a chosen point inside
another one, without threads or timing."""
from __future__ import annotations

from contextlib import contextmanager


@contextmanager
def competing(target, method, action):
    """Run ``action`` once, just before the first call of ``target.method``."""
    original = getattr(target, method)
    armed = [action]

    def hooked(*args, **kwargs):
        if armed:
            armed.pop()()
        return original(*args, **kwargs)

    setattr(target, method, hooked)
    try:
        yield armed
    finally:
        setattr(target, method, original)
    assert not armed, f"{method} was never called, so nothing competed"


@contextmanager
def before_first_write(store, action):
    """Run ``action`` once, when another request is about to write: just before
    it first opens a transaction or saves an object."""
    originals = {name: getattr(store, name) for name in ("observation_transaction", "save")}
    armed = [action]

    def hook(original):
        def hooked(*args, **kwargs):
            if armed and not store._observation_transaction_active:
                armed.pop()()
            return original(*args, **kwargs)
        return hooked

    for name, original in originals.items():
        setattr(store, name, hook(original))
    try:
        yield armed
    finally:
        for name, original in originals.items():
            setattr(store, name, original)
    assert not armed, "nothing was written, so nothing competed"
