# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""CVSS v3.1 base scores for posture findings (VISION Tier 2).

A posture finding is a misconfiguration, not a published vulnerability, so no
authority has scored it. The vectors here are **assigned by mcpscan**: one base
vector per check id, in one table a human can audit, and the number is always
*computed* from the vector by :func:`base_score` (the FIRST CVSS v3.1
specification's formula, checked against published vectors in the tests). A
score is never typed in by hand.

How a vector is chosen — the same rules for every row:

- **AV** is where an attacker must be to use the weakness the finding
  describes: ``L`` for a file or process on this machine, ``A`` for a listener
  on a non-loopback interface (the scanner sees the bind, not the routing), and
  ``N`` for content a remote party supplies (a package, a tool description).
- **AC** is ``H`` when the attacker first needs something outside their control
  (an upstream package compromised, hostile text reaching the model's context).
- **PR** is ``L`` when a local account is needed, ``N`` otherwise.
- **UI** is ``R`` when a person or their agent has to launch, load or call
  something for the weakness to matter.
- **S** is always ``U``. The table does not claim an impact outside the
  component it observed.
- **C/I/A** describe what the weakness yields at most, not what the scanner
  proved was taken.

What CVSS does not carry, so the number can differ from the finding's own
``severity``: likelihood, how common the pattern is, and what else the scan saw.
``severity`` is mcpscan's posture judgement; the CVSS base score is a
context-free description of the weakness class. Both are shown; neither
replaces the other.

No score, on purpose (absence over invention):

- **Known vulnerabilities** (``PIN-KNOWN-VULN``, ``VULN-KNOWN``) — the
  advisory's own CVSS is the authority, not a per-check constant.
- **Missing detective or governance controls** (``TELEMETRY-ABSENT``,
  ``TELEMETRY-STALE``, ``BROKER-*`` except the permissive allowlist) — CVSS
  scores a weakness an attacker uses, not the absence of a monitor.
- **Inspection health and observations** (``CONFIG-UNREADABLE``,
  ``LIVE-TOOLS-UNAVAILABLE``, ``LIVE-TOOLS-INCOMPLETE``, ``LISTENER-OBSERVED``,
  ``TOKEN-STORE-EXPIRED``, ``LP-GRANT-UNUSED``,
  ``LIVE-TOOL-OVERSIZED-DESCRIPTION``) — these report what the scanner could
  not see, or a fact that is not by itself exploitable.

CVSS v3.1 rather than v4.0: v4.0 scoring depends on FIRST's published lookup
table, which this module would have to vendor and keep current. v3.1 is a closed
formula. The ``version`` field is carried on every score so a later table can
sit beside this one.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass

from ..domain import Finding, Severity

CVSS_VERSION = "3.1"
_PREFIX = f"CVSS:{CVSS_VERSION}"

# FIRST CVSS v3.1 specification, section 7.4 (metric values).
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_SCOPE = ("U", "C")
_METRIC_ORDER = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_ALLOWED: dict[str, tuple[str, ...]] = {
    "AV": tuple(_AV),
    "AC": tuple(_AC),
    "PR": tuple(_PR_UNCHANGED),
    "UI": tuple(_UI),
    "S": _SCOPE,
    "C": tuple(_CIA),
    "I": tuple(_CIA),
    "A": tuple(_CIA),
}


class CvssVectorError(ValueError):
    """A vector string that is not a well-formed CVSS v3.1 base vector."""


def _parse(vector: str) -> dict[str, str]:
    """Validate a base vector strictly: exact prefix, every metric once, in order."""
    parts = vector.split("/")
    if len(parts) != len(_METRIC_ORDER) + 1 or parts[0] != _PREFIX:
        raise CvssVectorError(f"not a {_PREFIX} base vector: {vector!r}")
    metrics: dict[str, str] = {}
    for expected, part in zip(_METRIC_ORDER, parts[1:], strict=True):
        name, sep, value = part.partition(":")
        if not sep or name != expected or value not in _ALLOWED[expected]:
            raise CvssVectorError(f"bad metric {part!r} in {vector!r}")
        metrics[name] = value
    return metrics


def _roundup(value: float) -> float:
    """The specification's Roundup (appendix A): up to one decimal, float-safe."""
    scaled = round(value * 100000)
    if scaled % 10000 == 0:
        return scaled / 100000.0
    return (math.floor(scaled / 10000) + 1) / 10.0


def base_score(vector: str) -> float:
    """The CVSS v3.1 base score (0.0-10.0) for a base vector string.

    Raises:
        CvssVectorError: the string is not a complete, well-formed base vector.
    """
    m = _parse(vector)
    changed = m["S"] == "C"
    iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    privileges = (_PR_CHANGED if changed else _PR_UNCHANGED)[m["PR"]]
    exploitability = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * privileges * _UI[m["UI"]]
    if impact <= 0:
        return 0.0
    total = impact + exploitability
    return _roundup(min(1.08 * total, 10) if changed else min(total, 10))


def rating(score: float) -> str:
    """The qualitative severity rating for a score (specification section 5)."""
    if score == 0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


@dataclass(frozen=True)
class CvssScore:
    """A CVSS base score: the vector, and the number and rating derived from it."""

    version: str
    vector: str
    score: float
    rating: str

    @property
    def label(self) -> str:
        """One line for a report, e.g. ``CVSS 3.1 5.5 (Medium) CVSS:3.1/AV:L/…``."""
        return f"CVSS {self.version} {self.score:.1f} ({self.rating}) {self.vector}"

    def to_dict(self) -> dict[str, object]:
        """The JSON shape shared by the scan and atlas views."""
        return {
            "version": self.version,
            "vector": self.vector,
            "base_score": self.score,
            "rating": self.rating,
            "source": "mcpscan-assigned",
        }


def score_vector(vector: str) -> CvssScore:
    """Build a :class:`CvssScore` from a vector (the only way one is made)."""
    score = base_score(vector)
    return CvssScore(version=CVSS_VERSION, vector=vector, score=score, rating=rating(score))


def _v(metrics: str) -> str:
    return f"{_PREFIX}/{metrics}"


# --- shared vectors (one definition per weakness class) -----------------------
# A secret another local account or process can read.
_LOCAL_SECRET = _v("AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N")
# A secret that travels with the repository to anyone who can read it.
_REPO_SECRET = _v("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N")
# One credential shared by several servers: a second compromise is needed first.
_SHARED_SECRET = _v("AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N")
# Content a person installs that reads credential paths when it runs.
_CONTENT_READS_SECRET = _v("AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N")

# An MCP tool surface on a non-loopback interface; authentication not established.
_ADJACENT_SURFACE = _v("AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L")
# The same surface where the bind is the wildcard or a public address.
_NETWORK_SURFACE = _v("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L")
# A tool surface any local process can use without credentials.
_LOCAL_SURFACE = _v("AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L")

# Code from upstream runs here if upstream is compromised and the server relaunches.
_UPSTREAM_CODE = _v("AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H")

# Hostile text in the model's context runs commands with no approval prompt.
_UNPROMPTED_COMMANDS = _v("AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H")
# Hostile text can drive every tool of a server; what the tools do is not known.
_UNPROMPTED_TOOLS = _v("AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:L")
# Auto-approved tools that declare themselves destructive / as writing.
_UNPROMPTED_DESTRUCTIVE = _v("AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:H/A:H")
_UNPROMPTED_WRITE = _v("AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:H/A:N")

# Instructions to the model inside content the agent loads.
_INJECTED_INSTRUCTIONS = _v("AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N")
# A weaker signal of the same: hidden characters, or text steering other tools.
_SUSPECT_INSTRUCTIONS = _v("AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N")
# One tool able to receive calls meant for another of the same name.
_TOOL_MASQUERADE = _v("AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N")

# A tool parameter reaching a shell or eval in a locally launched server.
_TOOL_ARG_TO_CODE = _v("AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H")
_TOOL_ARG_TO_PATH = _v("AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N")
_TOOL_ARG_TO_FETCH = _v("AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N")

# Files another local account can change or read.
_LOCAL_TAMPER = _v("AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N")
_LOCAL_LOG_ACCESS = _v("AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N")

# --- the table ----------------------------------------------------------------
# Key: check id. Value: one vector, or a vector per finding severity where the
# check itself distinguishes how far the weakness reaches.
VECTORS: dict[str, str | Mapping[Severity, str]] = {
    # credentials
    "CRED-PLAINTEXT": _LOCAL_SECRET,
    "CRED-ENV": _LOCAL_SECRET,
    "CRED-PERMS": _LOCAL_SECRET,
    "CRED-GIT": _REPO_SECRET,
    "CRED-REUSE": _SHARED_SECRET,
    "TOKEN-STORE-PERMS": _LOCAL_SECRET,
    "HOOK-CREDENTIAL-PATH": _CONTENT_READS_SECRET,
    # exposure
    "EXPOSE-BIND": {Severity.HIGH: _ADJACENT_SURFACE, Severity.CRITICAL: _NETWORK_SURFACE},
    "LAN-EXPOSED": _ADJACENT_SURFACE,
    # LOW: loopback only. HIGH: the port is also bound beyond loopback; which
    # interface is not carried on the finding, so the adjacent vector is used.
    "LIVE-TOOLS-UNAUTHENTICATED": {
        Severity.LOW: _LOCAL_SURFACE,
        Severity.HIGH: _ADJACENT_SURFACE,
    },
    # supply chain
    "PIN-UNPINNED": _UPSTREAM_CODE,
    "SKILL-REMOTE-EXEC": _UPSTREAM_CODE,
    "HOOK-REMOTE-EXEC": _UPSTREAM_CODE,
    "DATAPACK-STORE-PERMS": _LOCAL_TAMPER,
    # tool scope / least privilege
    "SCOPE-DANGEROUS-ALLOW": _UNPROMPTED_COMMANDS,
    "SCOPE-DANGEROUS-AUTOAPPROVE": _UNPROMPTED_COMMANDS,
    "SCOPE-WILDCARD": _UNPROMPTED_TOOLS,
    "SCOPE-AUTOAPPROVE-WILDCARD": _UNPROMPTED_TOOLS,
    "SKILL-TOOLS-UNRESTRICTED": _UNPROMPTED_TOOLS,
    "BROKER-ALLOWLIST-PERMISSIVE": _UNPROMPTED_TOOLS,
    "LP-AUTOAPPROVE-DESTRUCTIVE": _UNPROMPTED_DESTRUCTIVE,
    "LP-AUTOAPPROVE-WRITE": _UNPROMPTED_WRITE,
    # tool poisoning / injected content
    "TOOL-INJECTION-TEXT": _INJECTED_INSTRUCTIONS,
    "LIVE-TOOL-INJECTION-TEXT": _INJECTED_INSTRUCTIONS,
    "SKILL-INJECTION-TEXT": _INJECTED_INSTRUCTIONS,
    "TOOL-HIDDEN-UNICODE": _SUSPECT_INSTRUCTIONS,
    "LIVE-TOOL-HIDDEN-UNICODE": _SUSPECT_INSTRUCTIONS,
    "SKILL-HIDDEN-UNICODE": _SUSPECT_INSTRUCTIONS,
    "LIVE-TOOL-CROSS-TOOL-DIRECTIVE": _SUSPECT_INSTRUCTIONS,
    "LIVE-TOOL-DUPLICATE-NAME": _TOOL_MASQUERADE,
    "LIVE-TOOL-SHADOW": _TOOL_MASQUERADE,
    # server source
    "SRC-SHELL-EXEC": _TOOL_ARG_TO_CODE,
    "SRC-CODE-EVAL": _TOOL_ARG_TO_CODE,
    "SRC-PATH-UNCONFINED": _TOOL_ARG_TO_PATH,
    "SRC-SSRF-FETCH": _TOOL_ARG_TO_FETCH,
    # logs another account can read or alter
    "TELEMETRY-PERMS": _LOCAL_LOG_ACCESS,
}

# Check ids deliberately left unscored, each with the reason a reader is shown.
_ADVISORY = "see the advisory's own CVSS"
_MISSING_CONTROL = "a missing control, not an exploitable weakness"
_OBSERVATION = "an observation or inspection gap, not an exploitable weakness"
UNSCORED: dict[str, str] = {
    "PIN-KNOWN-VULN": _ADVISORY,
    "VULN-KNOWN": _ADVISORY,
    "TELEMETRY-ABSENT": _MISSING_CONTROL,
    "TELEMETRY-STALE": _MISSING_CONTROL,
    "BROKER-ABSENT": _MISSING_CONTROL,
    "BROKER-MANIFEST-UNVERIFIED": _MISSING_CONTROL,
    "BROKER-NO-AUDIT": _MISSING_CONTROL,
    "BROKER-EVIDENCE-MISSING": _MISSING_CONTROL,
    "BROKER-EVIDENCE-MISMATCH": _MISSING_CONTROL,
    "BROKER-PARSE-ERROR": _OBSERVATION,
    "CONFIG-UNREADABLE": _OBSERVATION,
    "LIVE-TOOLS-UNAVAILABLE": _OBSERVATION,
    "LIVE-TOOLS-INCOMPLETE": _OBSERVATION,
    "LISTENER-OBSERVED": _OBSERVATION,
    "TOKEN-STORE-EXPIRED": _OBSERVATION,
    "LP-GRANT-UNUSED": _OBSERVATION,
    "LIVE-TOOL-OVERSIZED-DESCRIPTION": _OBSERVATION,
}


def cvss_for_check(check_id: str, severity: Severity | None = None) -> CvssScore | None:
    """The assigned score for a check id, or None where none is assigned.

    For a check whose vector depends on the finding's severity, pass the
    severity; without it (or with one the table does not list) the result is
    None rather than a guess.
    """
    entry = VECTORS.get(check_id)
    if entry is None:
        return None
    if isinstance(entry, str):
        return score_vector(entry)
    if severity is None or severity not in entry:
        return None
    return score_vector(entry[severity])


def cvss_for(finding: Finding) -> CvssScore | None:
    """The assigned CVSS base score for one finding (None: deliberately unscored)."""
    return cvss_for_check(finding.id, finding.severity)


def cvss_variants(check_id: str) -> tuple[CvssScore, ...]:
    """Every score a check id can carry, lowest first (for the reference matrix)."""
    entry = VECTORS.get(check_id)
    if entry is None:
        return ()
    vectors = {entry} if isinstance(entry, str) else set(entry.values())
    return tuple(sorted((score_vector(v) for v in vectors), key=lambda s: (s.score, s.vector)))


def unscored_reason(check_id: str) -> str | None:
    """Why a check id carries no CVSS score, or None if it has one / is unknown."""
    return UNSCORED.get(check_id)
