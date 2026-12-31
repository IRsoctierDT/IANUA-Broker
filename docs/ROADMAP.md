# IANUA-Broker build spawn roadmap

Living map from adversarial review (2026-09-10) and design residuals into
buildable slices. Prefer code/PRs over issue-only tracking.

## Shipped in v1.6.0

| ID | Change |
|---|---|
| `R-BROKER-EVIDENCE` | `broker.json` good postures / fronts require `evidence.expect_tip` + `expect_tip_hash`; optional `chain_path` tip verify |
| `R-WRAPPER-PATH` | `ianua-atb` wrapper must be path-qualified (anti-PATH spoof) |
| `R-INCOMPLETE-CAP` | `inspection_incomplete` servers grade-capped at **C** |
| `R-BASELINE-SIG-CI` | `--require-baseline-signature` + CI dogfood job that signs/verifies |
| `R-ROADMAP` | This file |

## Shipped after v1.6.0

Direction set by the owner after the 2026 scanner-landscape research (IANUA
`research/2026-10-09-security-scanner-landscape.md`). Each slice is stdlib,
offline by default, deterministic and fail-closed.

| ID | Released | Change |
|---|---|---|
| `R-LIVE-TOOLS` | 1.6.0 | Opt-in `--inspect-live-tools` + `--live-tools-target`: loopback-only MCP handshake and paginated `tools/list`, hardened (no proxy, no redirects, no credentials, size/depth/count/deadline caps); `LIVE-TOOL-*` checks; manifest digest as `tool_identity` so `baseline`/`diff` flag rug pulls |
| `R-LIVE-TOOL-DRIFT` | 1.7.0, 1.9.0, 1.11.0 | Per-tool drift facts and causes, a named-human ledger that accepts one tool version by digest, `baseline --import-mcp-lock` (mcpseal), `diff --sarif` |
| `R-LIVE-STDIO` | 1.8.0 | `--spawn-stdio NAME=IMAGE@sha256:…`: operator-supplied, digest-pinned image run in the ADR-18 sandbox |
| `R-LIVE-TOOLS-JSON` | 1.11.0 | `--tools-json [NAME=]PATH`: a saved `tools/list` checked and pinned offline |
| `R-STATUS-SYNC` | merged (#147, #149) | `STATUS.yaml`/`STATUS.md` release pointer bumped by release-please and asserted against `pyproject.toml`. The `updated` date is still set by hand |
| `R-SKILL-CONTENT` | 1.12.0 | `--inspect-skill-content`: static checks over `SKILL.md`, `.claude/agents`, `.claude/commands`, plugin manifests and hook declarations (T-701). Claude Code layout only; fixed shapes, not a safety verdict |
| `R-SERVER-SOURCE` | 1.12.0 | `--inspect-server-source`: `ast` checks of local Python MCP server source for tool parameters reaching a shell, `eval`/`exec`, an unconfined path or an unrestricted fetch (T-702). Python servers launched from a local `.py` file only; per-function analysis; accuracy not measured on a labelled corpus |
| `R-ATLAS-OWASP-MCP` | 1.13.0 | `atlas` cites the OWASP MCP Top 10 (2025 list) alongside the other frameworks (T-901). The list was a beta release when mapped; MCP09 and MCP10 have no check behind them |
| `R-AUTH-ANON-LISTING` | 1.13.0 | `LIVE-TOOLS-UNAUTHENTICATED` under `--inspect-live-tools`: the server listed its tools to a client that sent no credentials; High when the same port is also bound beyond loopback (T-902). Loopback HTTP targets only; `tools/call` and `Origin` validation are not tested; `mcpscan lan` does not run it |
| `R-ATLAS-OPT-IN` | 1.13.0 | `atlas` honours the same opt-in inspection flags as `scan`, with the same disclosures, and applies the `.mcpscan-accept.json` ledger so both `--fail-on` gates agree (T-903). Atlas JSON `schema_version` is `1.1` (optional `acceptance` and `cvss` objects per finding, plus `cvss_matrix`) |
| `R-CVSS-BASE` | 1.13.0 | CVSS v3.1 base score per finding in `atlas`, the HTML report and `scan --json`: one mcpscan-assigned vector per check id, score computed from the vector (T-904). Assigned by mcpscan, not by an authority; 17 check ids are deliberately unscored; no v4.0; SARIF `security-severity`, grades and `--fail-on` still use severity. Scan JSON `schema_version` is `1.2` |

## Built, not yet released

| ID | Change | Limits |
|---|---|---|
| `R-COMPLIANCE-SCORECARD` | `mcpscan compliance`: the scan's findings rolled up per framework item, with a status per item (findings, no findings, partly run, not assessed, no check) and the flags that would run the checks that did not (T-1001). First Tier 6 surface | Not a compliance attestation. Terminal and JSON only, no HTML view. ATT&CK and ATLAS list cited techniques only. "Ran" means the inspection was enabled, not that it had anything to inspect. No trend over time |

## Open

| ID | Pri | MVP | State |
|---|---|---|---|
| `R-ATB-TIP-EXPORT` | P0 follow | agent-trust-broker writes its audit tip into `broker.json` evidence automatically | Not started. The work is in the agent-trust-broker repository, not this one |
| `R-EXTRAS-SPLIT` | P2 | Optional extras: `graph`, `lan` install profiles | Not started |
| `R-NAME-CLARITY` | P2 | README hierarchy: scanner vs Agent Trust Broker | Not started |

## Direction: governance layer (Option B)

Scope, gap analysis and what is deliberately excluded:
[`proposals/GOVERNANCE_LAYER.md`](proposals/GOVERNANCE_LAYER.md); decision
record ADR-19.

| ID | Pri | MVP |
|---|---|---|
| `R-GOV-HISTORY` | P1 — **released 1.12.0** | `mcpscan history --record PATH` / `--store PATH`: opt-in, operator-named, hash-chained store of dated snapshots; first/last seen per asset, server, tool and finding; verified in full and fail-closed on every use (ADR-19) |
| `R-GOV-HISTORY-DRIFT` | P1 — **released 1.12.0** | `history --from N --to M` and drift-on-record, reusing `drift.diff` unchanged; `--fail-on-regression` |
| `R-GOV-LEAST-PRIVILEGE` | P1 — **released 1.12.0** | `LP-AUTOAPPROVE-DESTRUCTIVE` / `LP-AUTOAPPROVE-WRITE` / `LP-GRANT-UNUSED`: auto-approval grants joined to a named tool list's own annotations; least-privilege section in `trust --tools-json` |
| `R-GOV-HISTORY-SIGN` | P2 | Verify a detached signature over the history store, reusing the baseline channel under its own namespace |
| `R-GOV-SCHEDULE-RECORD` | P2 | `schedule` units that run `history --record` |
| `R-GOV-ATB-CHAIN-CONTRACT` | blocked | IANUA / ATB audit-chain contract (other repositories). Needs owner decisions: `chain_checkpoint` after log rotation; audit-first vs direct patches |

## Fenced

- Merging mcpscan with ATB runtime (ADR-17)
- Silent online egress
- Auto-fix of credentials/pinning
