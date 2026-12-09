# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Brafford Labs, LLC
"""Hypothesis profiles for the property tests.

The default profile is short and repeatable. For a longer, randomized run set
``GOVERNED_OBJECTS_PROPERTY_PROFILE=deep``.
"""
import os

from hypothesis import HealthCheck, settings

_COMMON = dict(deadline=None, database=None,
               suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large,
                                      HealthCheck.filter_too_much])

settings.register_profile("default", max_examples=40, derandomize=True, **_COMMON)
settings.register_profile("deep", max_examples=1500, **_COMMON)
settings.load_profile(os.environ.get("GOVERNED_OBJECTS_PROPERTY_PROFILE", "default"))
