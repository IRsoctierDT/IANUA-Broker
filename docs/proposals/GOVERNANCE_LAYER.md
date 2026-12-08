# Governance layer (Option B) — gap analysis and scope

**Status:** partly implemented on `feature/option-b-governance` (this document
says which parts) · **Decision record:** [ADR-19](../DECISIONS.md) ·
**Guardrails:** VISION invariants — assessment-only, offline by default,
secrets never persisted, advise-only.

Option A (the posture scanner) is shipped. Option B layers governance on the
scanner's discovery and audit engine. The owner named three pillars: a
persistent inventory, drift tracking over time, and least-privilege analysis.
This document records what already existed for each, what was missing, what
this branch builds, and what is deliberately left out. Nothing is described as
done unless its code and tests are in the branch.

## 1. Persistent inventory

**Existed before this branch**

- `mcpscan inventory` — a one-shot classified asset list (agent hosts, declared
  and running MCP servers, model servers, gateways, vector databases):
  `src/mcpscan/inventory/{model,classify,collect,fingerprint,render}.py`.
- `mcpscan baseline` writes one snapshot of posture **and** inventory to a file
  the operator names (`drift/snapshot.py`, `drift/baseline.py`), with an
  integrity digest and optional detached-signature verification.

**Missing**

- Anything that survives more than one run as a *series*. A baseline is a
  single point that the next `baseline` overwrites; there was no first-seen /
  last-seen per asset, and ADR-13 ("fully stateless") ruled a history store out.

**Built now**

- ADR-19, a narrow amendment of ADR-13 (see §5).
- `src/mcpscan/history/` — an opt-in, operator-named, hash-chained store of
  dated snapshots:
  - `model.py` — frozen types, typed errors, hard bounds (366 entries, 16 MiB,
    20 000 facts per entry, 4 096 characters per string).
  - `store.py` — pure parse / verify / append / render. Strict allowlisted
    shape; duplicate keys, unknown keys, wrong types, non-canonical order and
    unsupported schema versions are refused, never repaired.
  - `io.py` — the file edge: bounded read through `io_safe.safe_read_text`,
    symlinked store refused, atomic owner-only write.
  - `timeline.py`, `render.py` — first/last seen per asset, server, tool and
    finding; terminal and byte-stable JSON.
- `report/writer.py::replace_private` — atomic replace through an exclusively
  created sibling file that also serialises writers.
- CLI: `mcpscan history --record PATH` and `mcpscan history --store PATH`
  (`--verify`, `--expect-head`, `--from`, `--to`, `--json`).
- Tests: `tests/test_history.py`.

**Deliberately not built**

- **A default store location, or recording as a side effect of `scan`.** State
  exists only at a path the operator names (ADR-19).
- **Pruning / rotation inside a store.** A full store is refused; dropping old
  entries would look exactly like the truncation the chain is there to detect.
  The operator starts a new file.
- **Signing the store.** The chain is unkeyed: it detects edits, reordering and
  truncation inside the file, but whoever can replace the whole file can
  recompute it or roll it back. The control offered is `--expect-head` (the
  operator keeps the head hash elsewhere). Reusing the baseline's detached
  signature verification for the store is a reasonable follow-up, not done here.
- **Fleet / multi-host aggregation, a database, a server.** One file, one host.
  Anything else is a different product surface (VISION "enterprise") and would
  need its own ADR.
- **Deduplicating identical snapshots.** Each recording is an observation and
  moves last-seen, so identical postures are stored again; the bounds above cap
  the cost.

## 2. Drift tracking over time

**Existed before this branch**

- `mcpscan baseline` / `mcpscan diff` — two-point drift with direction
  (regression / improvement / informational) and cause
  (`drift/model.py`, `drift/diff.py`, `drift/render.py`).
- Per-tool drift for live manifests, `--import-mcp-lock`
  (`drift/mcpseal_import.py`), baseline staleness (`drift/staleness.py`),
  `diff --sarif` (`drift/sarif.py`).
- A named-human acceptance ledger for findings and for individual tool versions
  (`acceptance.py`).
- `mcpscan schedule` — emits an OS scheduler unit that re-runs scan + diff
  (`schedule.py`); no daemon.

**Missing**

- Drift across more than two points: no record of *when* something appeared,
  and no way to compare two past points without having kept both baseline files
  by hand.

**Built now**

- `history --store PATH --from N --to M` — drift between any two recorded
  snapshots. It calls `drift.diff.diff_snapshots` unchanged, so the semantics
  are those of `mcpscan diff`. There is no second differ.
- `history --record` prints drift against the previous snapshot and honours
  `--fail-on-regression`.
- The timeline reports, per recorded step, the number of changes, regressions
  and improvements against the step before it.
- "Disappearing security controls" are covered exactly as far as the existing
  model covers them: a control that disappears makes its check fire (a new
  finding → regression), and lost inspection visibility is
  `inspection_regression`. Both are tested across recorded points.
- `drift/diff.py`: `LP-*` findings are classed as `config_drift`, like
  `SCOPE-*`.

**Deliberately not built**

- **`mcpscan monitor` / a daemon.** `schedule` already covers cadence without a
  resident process.
- **`schedule` emitting `history --record`.** A one-line follow-up, left out to
  keep generated units unchanged in this branch.
- **The tool-drift acceptance ledger and SARIF for history drift.** `diff`
  remains the CI gate with acceptances and SARIF; history drift is terminal and
  JSON only.
- **New drift facts** (TLS/certificate changes, permission changes on files).
  The scanner does not collect those today; inventing facts the engine cannot
  observe would be fiction.
- **A fix for an existing limitation:** two findings with the same id at the
  same path on the same server share one drift key
  (`finding:<server>:<id>:<path>:<line>`), so drift sees one of them. This
  predates the branch and applies to `SCOPE-*` as well as `LP-*`; changing the
  key would invalidate existing baselines and needs an owner decision.

## 3. Least-privilege analysis

**Existed before this branch**

- `checks/tool_scope.py` — judges a grant by its text: `SCOPE-WILDCARD`,
  `SCOPE-AUTOAPPROVE-WILDCARD`, `SCOPE-DANGEROUS-ALLOW`,
  `SCOPE-DANGEROUS-AUTOAPPROVE` (shell/exec-like names).
- `mcpscan trust` — a Trust Score per declared server from five factors (secret
  access, tool privilege, autonomy, code provenance, exposure reach) and the
  risky combinations (`trust/analyze.py`); `mcpscan graph` builds attack paths
  on top (`graph/`).
- Live tool lists, including the four MCP behaviour hints, are captured and
  pinned (`discovery/live_tools.py`) — but only for drift.

**Missing**

- Nothing connected the two sides: which *actual* tools a grant auto-approves,
  and what those tools declare they do. A wildcard was "a wildcard" whether it
  covered three read-only tools or a `delete_*` family, and a grant for a tool
  the server no longer has went unnoticed.

**Built now**

- `src/mcpscan/checks/least_privilege.py` — a pure join of auto-approval grants
  (`autoApprove`, `permissions.allow` entries of the form `mcp__server__tool`,
  `mcp__server__*`, `mcp__server`) to a tool list captured **by server name**
  (`--tools-json NAME=PATH`, `--spawn-stdio NAME=…`). Three findings, each
  resting on two direct statements:
  - `LP-AUTOAPPROVE-DESTRUCTIVE` (high) — a grant covers a tool the server
    annotates `destructiveHint: true`.
  - `LP-AUTOAPPROVE-WRITE` (medium) — a grant covers a tool annotated
    `readOnlyHint: false` (or `destructiveHint: false`) and not destructive.
  - `LP-GRANT-UNUSED` (low) — a grant names one specific tool the server does
    not advertise, in a manifest known to be complete.
- Wired into `engine.scan`, so the findings appear in `scan`, `atlas`, SARIF,
  `baseline` / `diff` and `history`.
- `mcpscan trust --tools-json NAME=PATH` adds a least-privilege section (how
  many advertised tools are auto-approved, per grant, by declared effect). It
  does not change the Trust Score: the grants are already billed by the
  autonomy and tool-privilege factors. A manifest that cannot be read makes
  `trust` exit 2.
- Framework mappings for the three ids in `atlas/model.py`, sharing the
  `SCOPE-*` citation stack (ATT&CK T1548, OWASP LLM06, NIST AI RMF MANAGE, CIS
  Control 6). No ATLAS technique is cited: none names over-broad tool approval
  directly.
- Tests: `tests/test_least_privilege.py`, including clean fixtures that must
  yield zero findings.

**Deliberately not built, because the evidence is not direct**

- **"This server holds a credential its tools do not need."** Whether a tool
  needs a credential cannot be read from configuration or from a tool list.
  Not claimed.
- **Findings for unannotated tools.** A tool without hints is reported as
  *undeclared* in the `trust` view and produces no finding. The MCP defaults
  (absent `destructiveHint` means destructive) are not applied: a finding must
  rest on what the server stated.
- **Treating `readOnlyHint: true` as safe.** Annotations are untrusted claims;
  the output says so. A read-only claim only means no finding is raised.
- **Joining loopback `live://host:port` captures.** They carry no declared
  server name, so there is nothing to join on without guessing.
- **`trust --spawn-stdio`.** The sandboxed capture is joined in `scan`; `trust`
  accepts only saved manifests, to keep `trust` a no-execution command.
- **A finding for a bare whole-server allow (`mcp__server`) when no tool list is
  supplied.** `SCOPE-WILDCARD` does not flag that form today. It is a real gap,
  but closing it changes an existing check's behaviour for every user; left for
  an owner decision. With a tool list the grant *is* analysed.
- **A "minimal allow-list" generator, or any edit to a config.** Advise only
  (ADR-5); the remediation text names the tools to stop auto-approving.
- **Usage-based least privilege** (which tools an agent actually called). That
  needs runtime telemetry mcpscan does not collect and, per ADR-17, should not:
  it is the Agent Trust Broker's audit log.

## 4. Agent Trust Broker bridge — blocked, out of reach

These items live in other repositories (`IRsoctierDT/agent-trust-broker`,
`IRsoctierDT/IANUA`) that the session that produced this branch could not
reach. Nothing was attempted and nothing here stands in for them. ADR-17
forbids bringing ATB code into this repository, so they cannot be done from
this side.

| Item | Where | State | Needed from the owner |
|---|---|---|---|
| `R-ATB-TIP-EXPORT` — the broker writes its audit tip into `broker.json` evidence automatically | agent-trust-broker | Not started here | Access to that repository, or the work done there. The mcpscan side (`checks/broker.py`, `expect_tip` / `expect_tip_hash`) already reads the evidence. |
| IANUA / ATB audit-chain contract | IANUA, agent-trust-broker | Blocked on a decision | How the dashboard should treat an ATB `chain_checkpoint` after log rotation (accept the checkpoint as a new chain root, or require the pre-rotation segment to verify continuity). |
| Order of work on the above | — | Blocked on a decision | Audit-first (review the contract, then patch) versus direct patches. |

One thing in this branch is relevant to that contract without depending on it:
the history store's chain is a local file format owned by mcpscan
(`history/store.py`). It does not read, write or imitate the ATB audit chain,
and the two must not be assumed compatible.

## 5. ADR-19 in one paragraph

ADR-13 stays the default: `mcpscan` writes nothing but the report it is asked
for. ADR-19 adds one exception — a history store — only when the operator names
its path, with no default location, holding only what a baseline may hold
(facts, digests, locations; never a secret value), written owner-only and
atomically, bounded, append-only under a hash chain, schema-versioned, and
failing closed: a store that is unreadable, of an unknown version or fails
verification is an error (exit 2), never a partial view and never silently
reset.

## 6. Verification

- Unit and CLI tests: `tests/test_history.py`, `tests/test_least_privilege.py`.
- The default-run isolation and self-scan tests are unchanged and pass; a test
  asserts a plain `scan` leaves an empty directory empty.
- `./tools/gate.sh` (ruff format, ruff check, mypy --strict, bandit, pytest) is
  green on the branch; the numbers are in the pull request.
