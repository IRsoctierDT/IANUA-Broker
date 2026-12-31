# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""Compliance scorecard (VISION Tier 6): findings rolled up per framework item.

A view over what ``scan`` finds and what the atlas cites. It discovers nothing,
judges nothing new, and is not a compliance attestation: a row says whether the
checks mapped to a framework item ran and whether they reported anything.
"""

from .catalog import CLOSED_CATALOGS
from .model import (
    CHECK_ACTIVATION,
    Activation,
    ControlRow,
    FrameworkCard,
    Scorecard,
    Status,
    activation_hint,
    build_scorecard,
    scope_from_flags,
)

__all__ = [
    "CHECK_ACTIVATION",
    "CLOSED_CATALOGS",
    "Activation",
    "ControlRow",
    "FrameworkCard",
    "Scorecard",
    "Status",
    "activation_hint",
    "build_scorecard",
    "scope_from_flags",
]
