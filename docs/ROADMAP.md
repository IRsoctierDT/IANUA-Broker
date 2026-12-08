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

## Built, not yet released

| ID | Change | Limits |
|---|---|---|
| `R-SKILL-CONTENT` | `--inspect-skill-content`: static checks over `SKILL.md`, `.claude/agents`, `.claude/commands`, plugin manifests and hook declarations (T-701) | Claude Code layout only; fixed shapes, not a safety verdict |
| `R-SERVER-SOURCE` | `--inspect-server-source`: `ast` checks of local Python MCP server source for tool parameters reaching a shell, `eval`/`exec`, an unconfined path or an unrestricted fetch (T-702) | Python servers launched from a local `.py` file only; per-function analysis; accuracy not measured on a labelled corpus |

## Open

| ID | Pri | MVP | State |
|---|---|---|---|
| `R-ATB-TIP-EXPORT` | P0 follow | agent-trust-broker writes its audit tip into `broker.json` evidence automatically | Not started. The work is in the agent-trust-broker repository, not this one |
| `R-EXTRAS-SPLIT` | P2 | Optional extras: `graph`, `lan` install profiles | Not started |
| `R-NAME-CLARITY` | P2 | README hierarchy: scanner vs Agent Trust Broker | Not started |

## Fenced

- Merging mcpscan with ATB runtime (ADR-17)
- Silent online egress
- Auto-fix of credentials/pinning
