# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""Framework mappings for scanner findings (VISION Tier 2).

Maps every check id the scanner can emit to the security frameworks an
assessment consumer speaks: **MITRE ATT&CK**, **MITRE ATLAS**, **OWASP Top 10
for LLM Applications**, **OWASP MCP Top 10**, **NIST AI RMF** (function level),
and **CIS Controls v8** (control level).

The table is deliberately *data*, in one place, so a human can audit every
mapping. Mapping policy — conservative by construction:

- A framework reference is included only where the technique/control match is
  direct; a check with no solid match in some framework simply has no entry
  for it (absence over invention).
- NIST AI RMF is mapped at the **function** level (GOVERN/MAP/MEASURE/MANAGE)
  and CIS at the **control** level — deeper subcategory claims would imply a
  rigor this static table can't guarantee.
- OWASP MCP Top 10 ids and titles are the 2025 list as published at
  https://owasp.org/www-project-mcp-top-10/ (read 2026-12-30, when the project
  described it as a beta release). Re-check them against that page when the
  final list ships. Two items have no row here, because no check establishes
  them: **MCP09** (Shadow MCP Servers) — the scanner does not know which
  servers an organisation has approved — and **MCP10** (Context Injection &
  Over-Sharing). **MCP07** is cited for a missing broker and for a server that
  listed its tools to a client presenting no credentials; the exposure checks
  alone show a server is reachable, not that it fails to authenticate.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Framework(Enum):
    """A security framework the atlas can cite."""

    ATTACK = "mitre_attack"
    ATLAS = "mitre_atlas"
    OWASP_LLM = "owasp_llm_top10"
    OWASP_MCP = "owasp_mcp_top10"
    NIST_AI_RMF = "nist_ai_rmf"
    CIS = "cis_controls_v8"


_FRAMEWORK_LABELS: dict[Framework, str] = {
    Framework.ATTACK: "MITRE ATT&CK",
    Framework.ATLAS: "MITRE ATLAS",
    Framework.OWASP_LLM: "OWASP LLM Top 10",
    Framework.OWASP_MCP: "OWASP MCP Top 10",
    Framework.NIST_AI_RMF: "NIST AI RMF",
    Framework.CIS: "CIS Controls v8",
}


def framework_label(framework: Framework) -> str:
    """Human-readable framework name."""
    return _FRAMEWORK_LABELS[framework]


@dataclass(frozen=True)
class FrameworkRef:
    """One citation: a framework plus the technique/control it names."""

    framework: Framework
    ref: str  # e.g. "T1552.001", "AML.T0010", "LLM06", "MANAGE", "Control 6"
    title: str  # the framework's own name for it


# --- shared refs (one definition per citation, reused across checks) ---------
_CREDS_IN_FILES = FrameworkRef(
    Framework.ATTACK, "T1552.001", "Unsecured Credentials: Credentials In Files"
)
_ATLAS_CREDS = FrameworkRef(Framework.ATLAS, "AML.T0055", "Unsecured Credentials")
_LLM_SENSITIVE = FrameworkRef(Framework.OWASP_LLM, "LLM02", "Sensitive Information Disclosure")
_RMF_GOVERN = FrameworkRef(Framework.NIST_AI_RMF, "GOVERN", "Govern function")
_RMF_MAP = FrameworkRef(Framework.NIST_AI_RMF, "MAP", "Map function")
_RMF_MANAGE = FrameworkRef(Framework.NIST_AI_RMF, "MANAGE", "Manage function")
_CIS_DATA = FrameworkRef(Framework.CIS, "Control 3", "Data Protection")
_CIS_ACCESS = FrameworkRef(Framework.CIS, "Control 6", "Access Control Management")
_CIS_CONFIG = FrameworkRef(
    Framework.CIS, "Control 4", "Secure Configuration of Enterprise Assets and Software"
)
_CIS_APPSEC = FrameworkRef(Framework.CIS, "Control 16", "Application Software Security")

_SUPPLY_CHAIN = FrameworkRef(
    Framework.ATTACK, "T1195.002", "Supply Chain Compromise: Compromise Software Supply Chain"
)
# A known-vulnerable *dependency* named on the launch command (Wave 3 Feature V):
# the sub-technique for a compromised software dependency, not the wider supply
# chain, leads the VULN-KNOWN citation.
_SUPPLY_DEPS = FrameworkRef(
    Framework.ATTACK,
    "T1195.001",
    "Supply Chain Compromise: Compromise Software Dependencies and Development Tools",
)
_ATLAS_SUPPLY = FrameworkRef(Framework.ATLAS, "AML.T0010", "ML Supply Chain Compromise")
_LLM_SUPPLY = FrameworkRef(Framework.OWASP_LLM, "LLM03", "Supply Chain")

_PUBLIC_FACING = FrameworkRef(Framework.ATTACK, "T1190", "Exploit Public-Facing Application")
_ATLAS_PUBLIC = FrameworkRef(Framework.ATLAS, "AML.T0049", "Exploit Public-Facing Application")
_NETWORK_SERVICE_DISCOVERY = FrameworkRef(Framework.ATTACK, "T1046", "Network Service Discovery")

_VALID_ACCOUNTS = FrameworkRef(Framework.ATTACK, "T1078", "Valid Accounts")

# Token/credential stores at rest (Wave 2 Feature H). T1552 is the Unsecured
# Credentials parent; T1528 names the theft of a stored application access token
# — the exact prize a world-readable or stale token store hands an attacker.
_UNSECURED_CREDS = FrameworkRef(Framework.ATTACK, "T1552", "Unsecured Credentials")
_STEAL_APP_TOKEN = FrameworkRef(Framework.ATTACK, "T1528", "Steal Application Access Token")

_CMD_INTERPRETER = FrameworkRef(Framework.ATTACK, "T1059", "Command and Scripting Interpreter")
_ELEVATION = FrameworkRef(Framework.ATTACK, "T1548", "Abuse Elevation Control Mechanism")
_LLM_AGENCY = FrameworkRef(Framework.OWASP_LLM, "LLM06", "Excessive Agency")

# Static tool-poisoning heuristics (Wave 3 Feature T). Hidden Unicode is
# obfuscation that conceals the payload from a reviewer; an injected instruction
# impersonates a trusted role to hijack the agent. Both are LLM prompt injection
# in the ATLAS/OWASP-LLM sense.
_OBFUSCATION = FrameworkRef(Framework.ATTACK, "T1027", "Obfuscated Files or Information")
_IMPERSONATION = FrameworkRef(Framework.ATTACK, "T1656", "Impersonation")
_ATLAS_PROMPT_INJECTION = FrameworkRef(Framework.ATLAS, "AML.T0051", "LLM Prompt Injection")
_LLM_PROMPT_INJECTION = FrameworkRef(Framework.OWASP_LLM, "LLM01", "Prompt Injection")

# Agent-host logging health (Wave 3 Feature L). Absent/stale logging is the
# silent-log-collection-failure the report ties to Impair Defenses (T1562.003);
# a group/world-readable log both exposes and lets an adversary tamper with the
# audit trail. CIS Control 8 (Audit Log Management) is the direct control match.
_IMPAIR_LOGGING = FrameworkRef(
    Framework.ATTACK, "T1562.003", "Impair Defenses: Impair Command History Logging"
)
_CIS_AUDIT_LOG = FrameworkRef(Framework.CIS, "Control 8", "Audit Log Management")

# Agent Trust Broker posture (governance tier; docs/proposals/ATB_POSTURE_CHECK.md).
# A privileged tool with no broker in front of it is a missing reference monitor
# for a privileged action (T1548, Abuse Elevation Control Mechanism); an
# unverified tool manifest reopens tool-description poisoning — the same LLM
# prompt-injection family the tool-integrity checks map to; a broker whose
# posture cannot be confirmed (audit off, or a manifest that won't parse) is a
# defense left un-operative (T1562, Impair Defenses). Every row also cites NIST
# AI RMF GOVERN — governance is the honest home for the broker family.
_IMPAIR_DEFENSES = FrameworkRef(Framework.ATTACK, "T1562", "Impair Defenses")

# Agent content and server source (R-SKILL-CONTENT, R-SERVER-SOURCE). A
# download piped into a shell is Ingress Tool Transfer feeding a command
# interpreter. A tool parameter reaching a shell or eval is the model's output
# handled as code (OWASP LLM05). An unconfined path hands the tool the local
# filesystem (T1005). ATT&CK has no SSRF technique; T1090 (Proxy) is the closest
# direct match — the server is made to relay a request to a destination the
# caller could not reach itself.
_INGRESS_TRANSFER = FrameworkRef(Framework.ATTACK, "T1105", "Ingress Tool Transfer")
_LLM_OUTPUT = FrameworkRef(Framework.OWASP_LLM, "LLM05", "Improper Output Handling")
_LOCAL_DATA = FrameworkRef(Framework.ATTACK, "T1005", "Data from Local System")
_PROXY = FrameworkRef(Framework.ATTACK, "T1090", "Proxy")

# OWASP MCP Top 10 (2025 list). Titles are the project's own, verbatim.
_MCP_SECRETS = FrameworkRef(Framework.OWASP_MCP, "MCP01", "Token Mismanagement & Secret Exposure")
_MCP_SCOPE = FrameworkRef(Framework.OWASP_MCP, "MCP02", "Privilege Escalation via Scope Creep")
_MCP_TOOL_POISONING = FrameworkRef(Framework.OWASP_MCP, "MCP03", "Tool Poisoning")
_MCP_SUPPLY = FrameworkRef(
    Framework.OWASP_MCP, "MCP04", "Software Supply Chain Attacks & Dependency Tampering"
)
_MCP_CMD_INJECTION = FrameworkRef(Framework.OWASP_MCP, "MCP05", "Command Injection & Execution")
# Injected text in content the agent loads as instructions (skills, agents,
# commands). The same text inside tool metadata is MCP03, Tool Poisoning.
_MCP_PROMPT_INJECTION = FrameworkRef(
    Framework.OWASP_MCP, "MCP06", "Prompt Injection via Contextual Payloads"
)
_MCP_AUTHZ = FrameworkRef(
    Framework.OWASP_MCP, "MCP07", "Insufficient Authentication & Authorization"
)
_MCP_AUDIT = FrameworkRef(Framework.OWASP_MCP, "MCP08", "Lack of Audit and Telemetry")

# --- the mapping table --------------------------------------------------------
# Key: the finding id a check emits. Value: its citations, strongest-first.
MAPPINGS: dict[str, tuple[FrameworkRef, ...]] = {
    # credential hygiene
    "CRED-PLAINTEXT": (
        _CREDS_IN_FILES,
        _ATLAS_CREDS,
        _LLM_SENSITIVE,
        _MCP_SECRETS,
        _RMF_GOVERN,
        _CIS_DATA,
    ),
    # a plaintext secret in a RUNNING process's environment (Wave 2 Feature G):
    # the same Unsecured-Credentials family as a key in a file, just read live
    # from the process env — so it shares CRED-PLAINTEXT's citation stack
    "CRED-ENV": (
        _CREDS_IN_FILES,
        _ATLAS_CREDS,
        _LLM_SENSITIVE,
        _MCP_SECRETS,
        _RMF_GOVERN,
        _CIS_DATA,
    ),
    "CRED-PERMS": (_CREDS_IN_FILES, _ATLAS_CREDS, _MCP_SECRETS, _RMF_GOVERN, _CIS_DATA),
    "CRED-GIT": (_CREDS_IN_FILES, _ATLAS_CREDS, _MCP_SECRETS, _RMF_GOVERN, _CIS_DATA),
    # one credential reused across servers: a compromise pivots via the shared
    # (still valid) credential, so Valid Accounts leads the citation list
    "CRED-REUSE": (
        _VALID_ACCOUNTS,
        _CREDS_IN_FILES,
        _ATLAS_CREDS,
        _MCP_SECRETS,
        _RMF_GOVERN,
        _CIS_ACCESS,
    ),
    # token/credential store at rest: a readable file hands over a live token,
    # so Steal Application Access Token leads; a stale token is the same prize
    # left lying around
    "TOKEN-STORE-PERMS": (
        _STEAL_APP_TOKEN,
        _UNSECURED_CREDS,
        _CREDS_IN_FILES,
        _ATLAS_CREDS,
        _MCP_SECRETS,
        _RMF_GOVERN,
        _CIS_DATA,
    ),
    "TOKEN-STORE-EXPIRED": (
        _STEAL_APP_TOKEN,
        _UNSECURED_CREDS,
        _ATLAS_CREDS,
        _MCP_SECRETS,
        _RMF_GOVERN,
        _CIS_DATA,
    ),
    # exposure
    # An unverified listener is an inventory/configuration observation, not proof
    # of a public-facing application. T1046 is limited to the discovery relationship:
    # a listening network service is something adversary service enumeration can find.
    "LISTENER-OBSERVED": (_NETWORK_SERVICE_DISCOVERY, _RMF_MAP, _CIS_CONFIG),
    "EXPOSE-BIND": (_PUBLIC_FACING, _ATLAS_PUBLIC, _RMF_MANAGE, _CIS_CONFIG),
    "LAN-EXPOSED": (_PUBLIC_FACING, _ATLAS_PUBLIC, _RMF_MANAGE, _CIS_CONFIG),
    # version pinning / supply chain
    "PIN-UNPINNED": (_SUPPLY_CHAIN, _ATLAS_SUPPLY, _LLM_SUPPLY, _MCP_SUPPLY, _RMF_MAP, _CIS_APPSEC),
    "PIN-KNOWN-VULN": (
        _SUPPLY_CHAIN,
        _ATLAS_SUPPLY,
        _LLM_SUPPLY,
        _MCP_SUPPLY,
        _RMF_MAP,
        _CIS_APPSEC,
    ),
    # a known-vulnerable dependency (not just the pinned runner) named on a
    # server or process launch command (Wave 3 Feature V)
    "VULN-KNOWN": (_SUPPLY_DEPS, _ATLAS_SUPPLY, _LLM_SUPPLY, _MCP_SUPPLY, _RMF_MAP, _CIS_APPSEC),
    # tool scope / agency
    "SCOPE-DANGEROUS-ALLOW": (_CMD_INTERPRETER, _LLM_AGENCY, _MCP_SCOPE, _RMF_MANAGE, _CIS_ACCESS),
    "SCOPE-DANGEROUS-AUTOAPPROVE": (
        _CMD_INTERPRETER,
        _LLM_AGENCY,
        _MCP_SCOPE,
        _RMF_MANAGE,
        _CIS_ACCESS,
    ),
    "SCOPE-WILDCARD": (_ELEVATION, _LLM_AGENCY, _MCP_SCOPE, _RMF_MANAGE, _CIS_ACCESS),
    "SCOPE-AUTOAPPROVE-WILDCARD": (_ELEVATION, _LLM_AGENCY, _MCP_SCOPE, _RMF_MANAGE, _CIS_ACCESS),
    # least privilege (docs/proposals/GOVERNANCE_LAYER.md): an auto-approval
    # grant measured against the tool effects the server itself declares. The
    # same technique/control family as the SCOPE-* grant checks — the approval
    # prompt is the elevation control being bypassed — so they share its stack.
    # No ATLAS technique is cited: none names over-broad tool approval directly.
    "LP-AUTOAPPROVE-DESTRUCTIVE": (_ELEVATION, _LLM_AGENCY, _MCP_SCOPE, _RMF_MANAGE, _CIS_ACCESS),
    "LP-AUTOAPPROVE-WRITE": (_ELEVATION, _LLM_AGENCY, _MCP_SCOPE, _RMF_MANAGE, _CIS_ACCESS),
    "LP-GRANT-UNUSED": (_ELEVATION, _LLM_AGENCY, _MCP_SCOPE, _RMF_MANAGE, _CIS_ACCESS),
    # tool integrity / poisoning (Wave 3 Feature T)
    "TOOL-HIDDEN-UNICODE": (
        _OBFUSCATION,
        _ATLAS_PROMPT_INJECTION,
        _LLM_PROMPT_INJECTION,
        _MCP_TOOL_POISONING,
        _RMF_MANAGE,
        _CIS_APPSEC,
    ),
    "TOOL-INJECTION-TEXT": (
        _IMPERSONATION,
        _ATLAS_PROMPT_INJECTION,
        _LLM_PROMPT_INJECTION,
        _MCP_TOOL_POISONING,
        _RMF_MANAGE,
        _CIS_APPSEC,
    ),
    # agent-host logging health / telemetry (Wave 3 Feature L)
    "TELEMETRY-ABSENT": (_IMPAIR_LOGGING, _MCP_AUDIT, _RMF_MANAGE, _CIS_AUDIT_LOG),
    "TELEMETRY-STALE": (_IMPAIR_LOGGING, _MCP_AUDIT, _RMF_MANAGE, _CIS_AUDIT_LOG),
    "TELEMETRY-PERMS": (_IMPAIR_LOGGING, _MCP_AUDIT, _RMF_GOVERN, _CIS_AUDIT_LOG, _CIS_DATA),
    # Agent Trust Broker posture / governance (ATB_POSTURE_CHECK.md)
    "BROKER-ABSENT": (_ELEVATION, _LLM_AGENCY, _MCP_AUTHZ, _RMF_GOVERN, _CIS_ACCESS),
    "BROKER-MANIFEST-UNVERIFIED": (
        _IMPERSONATION,
        _ATLAS_PROMPT_INJECTION,
        _LLM_PROMPT_INJECTION,
        _MCP_TOOL_POISONING,
        _RMF_GOVERN,
        _CIS_APPSEC,
    ),
    "BROKER-NO-AUDIT": (_IMPAIR_LOGGING, _MCP_AUDIT, _RMF_GOVERN, _CIS_AUDIT_LOG),
    "BROKER-ALLOWLIST-PERMISSIVE": (_ELEVATION, _LLM_AGENCY, _MCP_SCOPE, _RMF_GOVERN, _CIS_ACCESS),
    "BROKER-PARSE-ERROR": (_IMPAIR_DEFENSES, _RMF_GOVERN, _CIS_CONFIG),
    # Tip evidence: good postures without a bound audit tip are self-attested
    # governance (defence evasion via an unverifiable broker claim).
    "BROKER-EVIDENCE-MISSING": (
        _IMPAIR_DEFENSES,
        _ATLAS_PROMPT_INJECTION,
        _LLM_AGENCY,
        _MCP_AUDIT,
        _RMF_GOVERN,
        _CIS_CONFIG,
    ),
    # Tip mismatch: declared tip id/hash does not match the readable chain —
    # the manifest is impersonating a sound broker.
    "BROKER-EVIDENCE-MISMATCH": (
        _IMPERSONATION,
        _IMPAIR_DEFENSES,
        _ATLAS_PROMPT_INJECTION,
        _MCP_AUDIT,
        _RMF_GOVERN,
        _CIS_AUDIT_LOG,
    ),
    # Inspection health: a host config the scanner could not read or parse. Maps
    # to Impair Defenses because an unparseable config is a defence-evasion
    # primitive — the surface goes un-inspected while the host may still load it.
    "CONFIG-UNREADABLE": (_IMPAIR_DEFENSES, _RMF_MANAGE, _CIS_CONFIG),
    # The detection catalog itself is a tampering target: whoever can write
    # the store decides what counts as a secret, so this is defence evasion
    # via the tool's own supply of detection content.
    "DATAPACK-STORE-PERMS": (_IMPAIR_DEFENSES, _SUPPLY_CHAIN, _RMF_GOVERN, _CIS_CONFIG),
    # Live tool manifests (R-LIVE-TOOLS): the same poisoning primitives as the
    # config-level TOOL-* checks, observed in what the running server actually
    # tells the model, so they share the TOOL-* citation stacks.
    "LIVE-TOOL-HIDDEN-UNICODE": (
        _OBFUSCATION,
        _ATLAS_PROMPT_INJECTION,
        _LLM_PROMPT_INJECTION,
        _MCP_TOOL_POISONING,
        _RMF_MANAGE,
        _CIS_APPSEC,
    ),
    "LIVE-TOOL-INJECTION-TEXT": (
        _IMPERSONATION,
        _ATLAS_PROMPT_INJECTION,
        _LLM_PROMPT_INJECTION,
        _MCP_TOOL_POISONING,
        _RMF_MANAGE,
        _CIS_APPSEC,
    ),
    # Directives steering other tools: the same poisoning technique, lower confidence.
    "LIVE-TOOL-CROSS-TOOL-DIRECTIVE": (
        _IMPERSONATION,
        _ATLAS_PROMPT_INJECTION,
        _LLM_PROMPT_INJECTION,
        _MCP_TOOL_POISONING,
        _RMF_MANAGE,
        _CIS_APPSEC,
    ),
    # Oversized metadata hides instructions from the approval dialog.
    "LIVE-TOOL-OVERSIZED-DESCRIPTION": (
        _OBFUSCATION,
        _ATLAS_PROMPT_INJECTION,
        _LLM_PROMPT_INJECTION,
        _MCP_TOOL_POISONING,
        _RMF_MANAGE,
        _CIS_APPSEC,
    ),
    # Name collisions (within one server or across servers) let a tool
    # masquerade as another and receive its calls: impersonation + agency.
    "LIVE-TOOL-DUPLICATE-NAME": (
        _IMPERSONATION,
        _ATLAS_PROMPT_INJECTION,
        _LLM_AGENCY,
        _MCP_TOOL_POISONING,
        _RMF_MANAGE,
        _CIS_APPSEC,
    ),
    "LIVE-TOOL-SHADOW": (
        _IMPERSONATION,
        _ATLAS_PROMPT_INJECTION,
        _LLM_AGENCY,
        _MCP_TOOL_POISONING,
        _RMF_MANAGE,
        _CIS_APPSEC,
    ),
    # Agent content (R-SKILL-CONTENT): the TOOL-* poisoning primitives, found in
    # text the agent loads as instructions rather than in tool metadata.
    "SKILL-HIDDEN-UNICODE": (
        _OBFUSCATION,
        _ATLAS_PROMPT_INJECTION,
        _LLM_PROMPT_INJECTION,
        _MCP_PROMPT_INJECTION,
        _RMF_MANAGE,
        _CIS_APPSEC,
    ),
    "SKILL-INJECTION-TEXT": (
        _IMPERSONATION,
        _ATLAS_PROMPT_INJECTION,
        _LLM_PROMPT_INJECTION,
        _MCP_PROMPT_INJECTION,
        _RMF_MANAGE,
        _CIS_APPSEC,
    ),
    "SKILL-REMOTE-EXEC": (
        _CMD_INTERPRETER,
        _INGRESS_TRANSFER,
        _LLM_SUPPLY,
        _MCP_SUPPLY,
        _RMF_MANAGE,
    ),
    "SKILL-TOOLS-UNRESTRICTED": (
        _CMD_INTERPRETER,
        _LLM_AGENCY,
        _MCP_SCOPE,
        _RMF_MANAGE,
        _CIS_ACCESS,
    ),
    # Hooks run as shell on agent events, with no model or prompt in the loop.
    "HOOK-REMOTE-EXEC": (
        _CMD_INTERPRETER,
        _INGRESS_TRANSFER,
        _LLM_SUPPLY,
        _MCP_SUPPLY,
        _RMF_MANAGE,
    ),
    "HOOK-CREDENTIAL-PATH": (_CREDS_IN_FILES, _ATLAS_CREDS, _MCP_SECRETS, _RMF_MANAGE, _CIS_DATA),
    # Server source (R-SERVER-SOURCE): a tool parameter reaching a dangerous call.
    "SRC-SHELL-EXEC": (_CMD_INTERPRETER, _LLM_OUTPUT, _MCP_CMD_INJECTION, _RMF_MANAGE, _CIS_APPSEC),
    "SRC-CODE-EVAL": (_CMD_INTERPRETER, _LLM_OUTPUT, _MCP_CMD_INJECTION, _RMF_MANAGE, _CIS_APPSEC),
    "SRC-PATH-UNCONFINED": (_LOCAL_DATA, _LLM_AGENCY, _RMF_MANAGE, _CIS_APPSEC),
    "SRC-SSRF-FETCH": (_PROXY, _LLM_AGENCY, _RMF_MANAGE, _CIS_APPSEC),
    # A live server that answered the handshake and tools/list with no
    # credentials presented (checks/authentication.py). T1190 as for the other
    # exposure rows; CIS Control 6 is the access-control match.
    "LIVE-TOOLS-UNAUTHENTICATED": (
        _PUBLIC_FACING,
        _ATLAS_PUBLIC,
        _MCP_AUTHZ,
        _RMF_MANAGE,
        _CIS_ACCESS,
    ),
    # Inspection health for the live surface, like CONFIG-UNREADABLE: an
    # un-inspected tool list is a defence-evasion gap.
    "LIVE-TOOLS-UNAVAILABLE": (_IMPAIR_DEFENSES, _RMF_MANAGE, _CIS_CONFIG),
    "LIVE-TOOLS-INCOMPLETE": (_IMPAIR_DEFENSES, _RMF_MANAGE, _CIS_CONFIG),
}


def refs_for(check_id: str) -> tuple[FrameworkRef, ...]:
    """The citations for one check id (empty for an unknown id — fail soft)."""
    return MAPPINGS.get(check_id, ())
