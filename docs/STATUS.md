# Delivery Status — IANUA-Broker (mcpscan)

Human-readable view of [`STATUS.yaml`](./STATUS.yaml) (the source of truth). Keep
the two in sync when a ticket changes state. Tickets and acceptance criteria are
defined in [`BACKLOG.md`](./BACKLOG.md); requirements in [`SPEC.md`](./SPEC.md).

- **Updated:** 2026-12-31
- **Released:** 1.14.0 (`ianua-broker` on PyPI) <!-- x-release-please-version -->
- **Test coverage:** 96.91% combined statement + branch coverage — `branch =
  true`, so this is the combined measure, not line coverage alone (gate:
  `fail_under = 90` in `pyproject.toml`). Measured on this tree on Linux,
  Python 3.13: 2529 passed, 5 skipped (4 need a non-root user, 1 needs a
  container runtime). CI runs the full OS × Python matrix; its figure can differ
  by OS-specific branches.

## Where things stand (2026-12-31)

Facts only; each line is checkable against the repo, PyPI or GitHub.

- **Last release:** 1.13.0 on 2026-12-30, a feature release (Sprint 9). The
  one before it was 1.12.0 on 2026-12-15 (Sprints 7 and 8).
- **Built but not released:** Sprint 10's compliance scorecard (T-1001). It
  is in the source tree with tests and in no PyPI release until release-please
  cuts one.
- **Open tickets:** T-402 (the dogfood run on a physical lab has not been
  done), T-601 (a GitHub setting this repo cannot verify), T-805 and T-806
  (not started), and T-807 (work in other repositories, blocked on owner
  decisions).
- **Not started:** `R-EXTRAS-SPLIT`, `R-NAME-CLARITY`. `R-ATB-TIP-EXPORT` is
  work in the agent-trust-broker repository, not this one.
- **Not independently reviewed:** the CVSS vectors released in 1.13.0 (T-904)
  were assigned by mcpscan and have not been reviewed by a second person.
- **Adoption:** not measured by this tracker. "Done" below means implemented
  and tested here; it says nothing about external use.

**Status legend**

| Status | Meaning |
|---|---|
| ✅ `done` | Implemented and backed by code + tests in this repo |
| 📄 `done_doc` | Required artifact/sign-off exists in the repo, but final acceptance is a human/process step |
| 🟡 `partial` | Repo-verifiable portion done + tested; part of the acceptance needs an external environment |
| ⏳ `pending` | Not yet completed |
| ❓ `unverified` | Acceptance needs an environment we can't inspect from the repo |

## Rollup

| Sprint | Name | State |
|---|---|---|
| 1 | Foundations & data model | ✅ done |
| 2 | Core engine: discovery, audit, scoring | ✅ done |
| 3 | Reporting & remediation | ✅ done |
| 4 | Online enrichment, integration & hardening | 🔄 in progress (T-402 🟡, T-407 ✅) |
| 5 | Live tool surface: manifests, poisoning, drift | ✅ done |
| 6 | Public release posture: scanning, dogfood, docs site | 🔄 in progress (T-601 🟡) |
| 7 | Agent content & server source checks | ✅ done — released 1.12.0 |
| 8 | Governance layer | 🔄 in progress (T-805 ⏳, T-806 ⏳, T-807 ⏳) |
| 9 | Framework mappings, CVSS scoring and authentication | ✅ done — released 1.13.0 |
| 10 | Audience views (VISION Tier 6) | 🔄 in progress (T-1001 ✅ unreleased) |

## Sprint 1 — Foundations & data model

| Ticket | Title | Owner | Status | Evidence |
|---|---|---|---|---|
| T-101 | Project scaffold & packaging | REL/ARCH | ✅ | `pyproject.toml`, `.github/workflows/ci.yml`, `LICENSE`, `src/mcpscan/cli.py` |
| T-102 | Core domain model | DE | ✅ | `src/mcpscan/domain.py`, `tests/test_domain.py` |
| T-103 | OS-aware path resolver | DE | ✅ | `src/mcpscan/adapters/paths.py`, `tests/test_paths.py` |
| T-104 | Safe file reader | DE/SEC | ✅ | `src/mcpscan/io_safe.py`, `tests/test_io_safe.py` |

## Sprint 2 — Core engine: discovery, audit, scoring

| Ticket | Title | Owner | Status | Evidence |
|---|---|---|---|---|
| T-201 | Socket/process enumeration | BE | ✅ | `discovery/sockets.py`, `tests/test_sockets.py` |
| T-202 | Exposure detection (0.0.0.0) | BE/SEC | ✅ | `checks/exposure.py`, `discovery/sockets.py`, `tests/test_checks_other.py` |
| T-203 | MCP confirmation probe | BE | ✅ | `discovery/probe.py`, `tests/test_probe.py` |
| T-204 | Declared-server discovery | BE | ✅ | `engine.py`, `adapters/claude.py`, `tests/test_engine.py` |
| T-205 | Host adapter + Claude adapter | BE/ARCH | ✅ | `adapters/base.py`, `adapters/claude.py`, `tests/test_engine.py` |
| T-206 | Secret detection + redaction core | BE/SEC | ✅ | `checks/secrets.py`, `redaction.py`, `tests/test_checks_secrets.py`, `tests/test_redaction.py` |
| T-207 | Secret-at-rest checks | BE | ✅ | `checks/secrets.py`, `tests/test_checks_secrets.py` |
| T-208 | Tool-scope / auto-approval checks | BE | ✅ | `checks/tool_scope.py`, `tests/test_checks_other.py` |
| T-209 | Version-pinning checks | BE | ✅ | `checks/pinning.py`, `tests/test_checks_other.py`, `tests/test_enrichment.py` |
| T-210 | Scoring engine | BE | ✅ | `scoring.py`, `tests/test_checks_other.py` |
| T-211 | Code Quality pass (post-sprint) | CQ | ✅ | `ci.yml`, `pyproject.toml`, `tests/conftest.py` |

> **T-201 note:** permission-degradation AC now directly tested
> (`test_proc_name_denied_marks_incomplete_but_keeps_socket`).
> **T-205 note:** adapter seam + Claude impl shipped; the AC's "stub adapter
> proves no core change" holds by design but has no dedicated stub-adapter test.

## Sprint 3 — Reporting & remediation

| Ticket | Title | Owner | Status | Evidence |
|---|---|---|---|---|
| T-301 | Terminal renderer | BE | ✅ | `report/terminal.py`, `cli.py`, `tests/test_report.py`, `tests/test_cli.py` |
| T-302 | JSON renderer | BE | ✅ | `report/json_report.py`, `tests/test_report.py` (byte-stable) |
| T-303 | Static HTML renderer | BE | ✅ | `report/html.py`, `tests/test_report.py` |
| T-304 | Remediation content | BE/SEC | ✅ | `checks/*.py` (remediation + rationale per finding type) |
| T-305 | `--show-secrets` gating + output perms | SEC/BE | ✅ | `cli.py`, `report/writer.py`, `tests/test_report.py`, `tests/test_cli.py` |
| T-306 | Path privacy (relativize home) | BE | ✅ | `report/common.py`, `report/__init__.py`, `tests/test_report.py` |
| T-212 | Test corpus: clean + golden fixtures | QA | ✅ | `tests/test_engine.py`, `tests/test_checks_other.py`, `tests/test_checks_secrets.py`, `tests/test_report.py` |

> **T-304 note:** remediation strings are exercised indirectly via check tests,
> not a dedicated remediation test.
> **T-212 note:** ID is in the 2xx series (added via review F2) but scheduled in Sprint 3.

## Sprint 4 — Online enrichment, integration & hardening

| Ticket | Title | Owner | Status | Evidence |
|---|---|---|---|---|
| T-401 | `--online` OSV/PyPI enrichment | IE | ✅ | `enrichment/osv.py`, `engine.py`, `tests/test_enrichment.py` |
| T-402 | End-to-end dogfood on real lab | IE/QA | 🟡 | `tests/test_e2e_dogfood.py` (full-pipeline + live probe/enumeration; physical lab still manual) |
| T-403 | Self-scan (NFR-SEC4) | SEC | ✅ | `tests/test_self_scan.py` |
| T-404 | Cross-platform verification + coverage gate | QA | ✅ | `ci.yml` (3-OS × 3-Py matrix), `pyproject.toml` (`fail_under=90`) |
| T-405 | Security Reviewer sign-off | SEC | 📄 | `docs/SECURITY_SIGNOFF.md` |
| T-406 | Docs, onboarding, issue/PR templates | REL | ✅ | `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `.github/PULL_REQUEST_TEMPLATE.md`, `.github/ISSUE_TEMPLATE/*` |
| T-407 | PyPI release | REL | ✅ | `.github/workflows/release-please.yml`, `docs/RELEASING.md` — `ianua-broker` published to PyPI via Trusted Publishing |

> **T-404 note:** the "coverage gate met" portion of the AC was satisfied by
> adding `fail_under = 90` (PR #1, this work). Cross-platform "suite green" is
> confirmed per-run by CI, not statically.
> **T-405 note:** sign-off doc present; threat-model row verification is a human
> attestation.
> **T-407 note:** `ianua-broker` is published to PyPI via release-please +
> Trusted Publishing (OIDC, no stored token). The distribution was renamed from
> `ai-agentic-mcpscan`; the import package and `mcpscan` CLI are unchanged.

## Sprint 5 — Live tool surface: manifests, poisoning, drift

The 1.6.0 → 1.11.0 wave. Each ticket is a shipped, released slice; the release
it landed in is named so a row can be traced to `CHANGELOG.md`.

| Ticket | Title | Owner | Status | Release | Evidence |
|---|---|---|---|---|---|
| T-501 | Live MCP tool manifest capture & check | BE/SEC | ✅ | 1.6.0 (#123) | `discovery/live_tools.py`, `checks/live_tools.py`, `tests/test_live_tools.py` |
| T-502 | Per-tool pinning in baseline/diff | BE | ✅ | 1.7.0 (#126) | `drift/baseline.py`, `drift/diff.py`, `tests/test_drift.py` |
| T-503 | Stdio server inspection inside a container sandbox | SEC/BE | ✅ | 1.8.0 (#128) | `discovery/stdio_sandbox.py`, `tests/test_stdio_sandbox.py`, ADR-18 |
| T-504 | mcpseal lockfile import as baseline pins | BE | ✅ | 1.9.0 (#130) | `drift/mcpseal_import.py`, `tests/test_mcpseal_import.py` |
| T-505 | Generated README sections gated in CI | REL | ✅ | 1.9.1 (#132) | `tools/build_readme.py`, `tests/test_readme_sync.py` |
| T-506 | Tool-poisoning directive detection | SEC | ✅ | 1.10.0 (#135) | `checks/tool_directives.py`, `tests/test_tool_directives.py`, `BENCHMARKS.md` |
| T-507 | Offline manifest check + drift as SARIF | BE | ✅ | 1.11.0 (#138) | `drift/sarif.py`, `drift/staleness.py`, `tests/test_drift.py`, `tests/test_report_sarif.py` |

> **T-503 note:** ADR-18 is the binding constraint — a stdio server is launched
> only inside a container sandbox, never on the host. CI exercises the real path
> in the `stdio sandbox (real container)` job, not a mock.
> **T-506 note:** MCPTox held-out recall went 0% → 94%; the measurement and its
> method are recorded in [`BENCHMARKS.md`](./BENCHMARKS.md).
> **T-507 note:** the offline half is the point — a saved manifest is checked
> without contacting the server, so drift detection does not depend on the
> server still being reachable or still being honest.

## Sprint 6 — Public release posture: scanning, dogfood, docs site

Going public is what made the rest of this sprint possible: code scanning,
SARIF upload and Pages are all free on a public repository and were each
blocked while it was private.

| Ticket | Title | Owner | Status | Evidence |
|---|---|---|---|---|
| T-601 | Public repository with code scanning enabled | SEC/REL | 🟡 | `codeql.yml`, `mcpscan.yml`, `tests/test_ci_guards.py` (workflows committed + guarded; the GitHub setting itself is not repo-verifiable) |
| T-602 | Pre-merge CodeQL on pull requests | SEC | ✅ | `codeql.yml` (`pull_request` trigger restored in #146) |
| T-603 | MCPscan dogfood in CI: self-scan + SARIF upload | SEC/QA | ✅ | `mcpscan.yml`, `tests/test_self_scan.py` |
| T-604 | `docs/` published to GitHub Pages behind a human gate | REL | ✅ | `pages.yml`, `docs/index.html`, `docs/.nojekyll` |
| T-605 | Tracker anchored to the released version | QA/REL | ✅ | `tests/test_status_sync.py`, `release-please-config.json` |
| T-606 | Lab topology on RFC 5737 documentation addresses | SEC/DOC | ✅ | `docs/dogfood/NETWORK_LAB.md`, `docs/LAN_OPERATOR_GUIDE.md`, `lab/synthetic/docker-compose.yml` |

> **T-601 note:** the workflows are committed and testable; whether the
> repository is public with code scanning enabled is a GitHub setting this repo
> cannot inspect, so the row stays 🟡. It was confirmed externally on
> 2026-10-23 by CodeQL succeeding after three consecutive configuration-error
> failures and by the dogfood job no longer skipping its visibility gate. It
> regressed from late November while the repository was private (Actions jobs
> blocked on metered minutes; CodeQL failing with "Code scanning is not enabled",
> as `codeql.yml` was then the one ungated workflow) and was restored on
> 2026-12-05, when the repository API again reported it public. Every Advanced
> Security job is now visibility-gated, enforced by `tests/test_ci_guards.py`.
> **T-603 note:** the CI counterpart to T-403's in-suite self-scan. First live
> run reported overall posture **A** with two INFO findings, both the hosted
> runner's own sshd rather than anything in this repo. The scan step is
> `continue-on-error` by design so SARIF and triage evidence always upload —
> **a green check does not by itself mean zero findings**; read the job summary.
> **T-605 note:** cross-file parity alone could not catch both status docs going
> stale together, which is how this tracker sat at v1.6.0 through five releases.
> `meta.release` is now asserted against `pyproject.toml` and carried by
> release-please as an extra-file, so a release PR bumps all four files in one
> commit.
> **T-606 note:** behaviour-preserving by design — TEST-NET is `is_private`, so
> `classify_reachability()` returns `private_lan`/HIGH exactly as for an RFC
> 1918 address and `lan/scope.py` accepts the target, leaving every expected
> finding in the runbook correct verbatim.

## Sprint 7 — Agent content & server source checks

Two opt-in inspections, both static and read-only, off by default. Released in
1.12.0 (#188).

| Ticket | Title | Owner | Status | Release | Evidence |
|---|---|---|---|---|---|
| T-701 | Static checks over skills, agents, commands, plugins and hooks | SEC/BE | ✅ | 1.12.0 | `checks/skill_content.py`, `discovery/agent_content.py`, `tests/test_checks_skill_content.py`, `tests/test_agent_content_discovery.py`, `tests/test_engine_content_source.py` |
| T-702 | Source checks of local Python MCP servers | SEC/BE | ✅ | 1.12.0 | `checks/server_source.py`, `discovery/server_source.py`, `tests/test_checks_server_source.py`, `tests/test_engine_content_source.py` |

> **T-701 note:** `--inspect-skill-content` emits six check ids
> (`SKILL-HIDDEN-UNICODE`, `SKILL-INJECTION-TEXT`, `SKILL-REMOTE-EXEC`,
> `SKILL-TOOLS-UNRESTRICTED`, `HOOK-REMOTE-EXEC`, `HOOK-CREDENTIAL-PATH`). It
> covers the Claude Code layout only (`.claude/` and plugin roots); other
> hosts' rule and skill files are not read. It matches fixed shapes — it does
> not judge whether instructions are sensible, and a clean result is not a
> safety verdict. Checked once by hand against 367 installed skill, agent and
> command files: 5 hits, all accurate (4 unrestricted `Bash` grants, 1
> pipe-to-shell install); three false positives found in that pass were fixed
> and are regression tests. That is one machine's sample, not a benchmark.
> **T-702 note:** `--inspect-server-source` emits four check ids
> (`SRC-SHELL-EXEC`, `SRC-CODE-EVAL`, `SRC-PATH-UNCONFINED`, `SRC-SSRF-FETCH`).
> Python only, and only servers whose launch command names a local `.py` file;
> `python -m`, `npx`/`uvx`, containers and other languages are out of scope and
> produce no finding. The analysis is per function: a parameter handed to a
> helper is treated as checked, so laundering through a helper is missed by
> design. No recall or precision figure exists — it has not been measured
> against a labelled corpus of real servers.
## Sprint 8 — Governance layer

Option B: governance on top of the scanner's discovery and audit engine. Gap
analysis, scope and exclusions are in
[`proposals/GOVERNANCE_LAYER.md`](proposals/GOVERNANCE_LAYER.md); the state
decision is ADR-19. T-801 to T-804 were released in 1.12.0 (#187); T-805 to
T-807 are not started.

| Ticket | Title | Owner | Status | Evidence |
|---|---|---|---|---|
| T-801 | Governance gap analysis + ADR-19 (opt-in history amends ADR-13) | ARCH | ✅ | `docs/proposals/GOVERNANCE_LAYER.md`, `docs/DECISIONS.md` |
| T-802 | Persistent inventory: opt-in hash-chained history store | BE/SEC | ✅ | `history/model.py`, `history/store.py`, `history/io.py`, `report/writer.py`, `tests/test_history.py` |
| T-803 | Drift over time: first/last seen and drift between recorded points | BE | ✅ | `history/timeline.py`, `history/render.py`, `cli.py`, `tests/test_history.py` |
| T-804 | Least-privilege analysis of auto-approval grants | SEC/BE | ✅ | `checks/least_privilege.py`, `engine.py`, `trust/`, `atlas/model.py`, `tests/test_least_privilege.py` |
| T-805 | Detached-signature verification for the history store | SEC | ⏳ | — |
| T-806 | `schedule` units that run `history --record` | BE | ⏳ | — |
| T-807 | ATB bridge: `R-ATB-TIP-EXPORT` and the IANUA/ATB audit-chain contract | IE | ⏳ | — (other repositories; blocked on owner decisions) |

> **T-802 note:** the chain is unkeyed. It detects edits, reordering and
> truncation inside the file; a whole-file replacement or rollback is caught
> only when the operator pins the head hash with `--expect-head`. T-805 is the
> keyed follow-up.
> **T-804 note:** findings need a tool list captured by server name
> (`--tools-json NAME=PATH` or `--spawn-stdio NAME=…`). Unannotated tools raise
> nothing, and whether a server needs a credential is not claimed — neither is
> provable from configuration.
> **T-807 note:** lives in `agent-trust-broker` and `IANUA`, which this branch
> could not reach; ADR-17 keeps ATB code out of this repository. Open owner
> decisions: how the dashboard treats an ATB `chain_checkpoint` after log
> rotation, and audit-first versus direct patches.

## Sprint 9 — Framework mappings, CVSS scoring and authentication

Released in 1.13.0 (#201). Extends `atlas` and adds one check; nothing here
changes a default scan's findings, grades or gate.

| Ticket | Title | Owner | Status | Release | Evidence |
|---|---|---|---|---|---|
| T-901 | OWASP MCP Top 10 citations in atlas | SEC | ✅ | 1.13.0 | `atlas/model.py`, `tests/test_atlas.py` |
| T-902 | Unauthenticated tool-listing check | SEC/BE | ✅ | 1.13.0 | `checks/authentication.py`, `engine.py`, `tests/test_authentication.py` |
| T-903 | atlas parity with scan: opt-in inspections and acceptance ledger | BE | ✅ | 1.13.0 | `cli.py`, `atlas/render.py`, `tests/test_cli.py` |
| T-904 | CVSS v3.1 base scores per finding | SEC | ✅ | 1.13.0 | `atlas/cvss.py`, `report/html.py`, `report/json_report.py`, `tests/test_cvss.py` |

> **T-901 note:** 43 of 53 check ids cite an entry of the 2025 list, which was
> a beta release when mapped. MCP09 (Shadow MCP Servers) and MCP10 (Context
> Injection & Over-Sharing) are cited by no check; the bind and LAN exposure
> checks deliberately carry no MCP entry rather than a loose one.
> **T-902 note:** `LIVE-TOOLS-UNAUTHENTICATED` fires when a server completes
> the `--inspect-live-tools` handshake and lists its tools although the client
> sent no credentials: LOW on loopback, HIGH when the same port is also bound
> beyond loopback. Loopback HTTP targets only. `tools/call` and `Origin`
> validation are not tested, and `mcpscan lan` does not run it, so
> authentication across the network is still unassessed.
> **T-903 note:** `atlas` previously ignored the opt-in inspection flags and
> the `.mcpscan-accept.json` ledger, so it could map fewer findings and gate
> differently than `scan` on the same host. Both now share one code path.
> Atlas JSON `schema_version` is `1.1`.
> **T-904 note:** one vector per check id, assigned by mcpscan and not by any
> authority; the score is computed from the vector with the FIRST v3.1 base
> formula. 36 check ids are scored and 17 are deliberately unscored with a
> stated reason. Shown in `atlas`, the HTML report and `scan --json`
> (`schema_version` `1.2`). Grades, `--fail-on` and SARIF `security-severity`
> still use severity. The vectors have not been reviewed by a second person.
> No CVSS v4.0.

## Sprint 10 — Audience views (VISION Tier 6)

In progress. One surface is built and **unreleased**: in the source tree, in no
PyPI release yet. The rest of Tier 6 (risk summary, heat maps, trend views) is
not started.

| Ticket | Title | Owner | Status | Release | Evidence |
|---|---|---|---|---|---|
| T-1001 | Compliance scorecard: findings per framework item | SEC/BE | ✅ | unreleased | `compliance/model.py`, `compliance/catalog.py`, `compliance/render.py`, `cli.py`, `tests/test_compliance.py` |

> **T-1001 note:** `mcpscan compliance` rolls a scan's findings up per
> framework item and gives each a status: findings, no findings, partly run,
> not assessed, or no check. It honours the opt-in inspection flags and names
> the flags that would run the checks that did not. It is not a compliance
> attestation: a status describes what mcpscan's checks reported, and "ran"
> means the inspection was enabled, not that it had anything to inspect. OWASP
> LLM, OWASP MCP, NIST AI RMF and CIS are listed in full, so items with no
> check are visible; ATT&CK and ATLAS list cited techniques only. Terminal and
> JSON output; no HTML view and no trend over time.
