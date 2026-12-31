# Copyright 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""Complete item lists for the frameworks that publish a closed list.

The scorecard needs a denominator: for a framework with a fixed number of
items it must show the items **no check maps to**, or a short list of cited
items would read as full coverage. Four frameworks have such a list. MITRE
ATT&CK and MITRE ATLAS do not (hundreds of techniques, most irrelevant to an
MCP posture scan), so they have no entry here and the scorecard lists only the
techniques a check cites.

Sources, each read on 2026-12-31 unless noted. Re-check them when a framework
publishes a new version; ``tests/test_compliance.py`` fails if a title here
and the atlas mapping table ever disagree.

- OWASP Top 10 for LLM Applications, 2025 list — https://genai.owasp.org/llm-top-10/
- OWASP MCP Top 10, 2025 list (a beta release when read on 2026-12-30) —
  https://owasp.org/www-project-mcp-top-10/
- NIST AI RMF 1.0 — its four functions. The atlas maps at function level only.
- CIS Critical Security Controls — https://www.cisecurity.org/controls/cis-controls-list
  The page read was labelled v8.1; the atlas labels the framework "v8". The 18
  control numbers and titles here are as that page lists them.
"""

from __future__ import annotations

from ..atlas.model import Framework

CLOSED_CATALOGS: dict[Framework, tuple[tuple[str, str], ...]] = {
    Framework.OWASP_LLM: (
        ("LLM01", "Prompt Injection"),
        ("LLM02", "Sensitive Information Disclosure"),
        ("LLM03", "Supply Chain"),
        ("LLM04", "Data and Model Poisoning"),
        ("LLM05", "Improper Output Handling"),
        ("LLM06", "Excessive Agency"),
        ("LLM07", "System Prompt Leakage"),
        ("LLM08", "Vector and Embedding Weaknesses"),
        ("LLM09", "Misinformation"),
        ("LLM10", "Unbounded Consumption"),
    ),
    Framework.OWASP_MCP: (
        ("MCP01", "Token Mismanagement & Secret Exposure"),
        ("MCP02", "Privilege Escalation via Scope Creep"),
        ("MCP03", "Tool Poisoning"),
        ("MCP04", "Software Supply Chain Attacks & Dependency Tampering"),
        ("MCP05", "Command Injection & Execution"),
        ("MCP06", "Prompt Injection via Contextual Payloads"),
        ("MCP07", "Insufficient Authentication & Authorization"),
        ("MCP08", "Lack of Audit and Telemetry"),
        ("MCP09", "Shadow MCP Servers"),
        ("MCP10", "Context Injection & Over-Sharing"),
    ),
    Framework.NIST_AI_RMF: (
        ("GOVERN", "Govern function"),
        ("MAP", "Map function"),
        ("MEASURE", "Measure function"),
        ("MANAGE", "Manage function"),
    ),
    Framework.CIS: (
        ("Control 1", "Inventory and Control of Enterprise Assets"),
        ("Control 2", "Inventory and Control of Software Assets"),
        ("Control 3", "Data Protection"),
        ("Control 4", "Secure Configuration of Enterprise Assets and Software"),
        ("Control 5", "Account Management"),
        ("Control 6", "Access Control Management"),
        ("Control 7", "Continuous Vulnerability Management"),
        ("Control 8", "Audit Log Management"),
        ("Control 9", "Email and Web Browser Protections"),
        ("Control 10", "Malware Defenses"),
        ("Control 11", "Data Recovery"),
        ("Control 12", "Network Infrastructure Management"),
        ("Control 13", "Network Monitoring and Defense"),
        ("Control 14", "Security Awareness and Skills Training"),
        ("Control 15", "Service Provider Management"),
        ("Control 16", "Application Software Security"),
        ("Control 17", "Incident Response Management"),
        ("Control 18", "Penetration Testing"),
    ),
}
