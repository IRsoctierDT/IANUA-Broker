# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""Framework atlas (VISION Tier 2): findings mapped to security frameworks.

Public surface: the mapping table plus its render functions. The atlas adds
citations to what ``scan`` finds; it discovers nothing and judges nothing new.
:mod:`.cvss` adds a CVSS v3.1 base score per check id, assigned by mcpscan and
computed from an auditable vector table.
"""

from .cvss import (
    CVSS_VERSION,
    UNSCORED,
    VECTORS,
    CvssScore,
    CvssVectorError,
    base_score,
    cvss_for,
    cvss_for_check,
    cvss_variants,
    unscored_reason,
)
from .model import MAPPINGS, Framework, FrameworkRef, framework_label, refs_for

__all__ = [
    "CVSS_VERSION",
    "MAPPINGS",
    "UNSCORED",
    "VECTORS",
    "CvssScore",
    "CvssVectorError",
    "Framework",
    "FrameworkRef",
    "base_score",
    "cvss_for",
    "cvss_for_check",
    "cvss_variants",
    "framework_label",
    "refs_for",
    "unscored_reason",
]
