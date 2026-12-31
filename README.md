# IANUA-Broker 

> Local-first, **offline-by-default** security posture scanner for MCP /
> local-agent setups. Find exposed servers, plaintext secrets, over-broad tool
> scopes, and unpinned packages — then fix the highest-impact issues first.

**Status:** Stable (`v1.x`) — safe to run (read-only, offline by default), with
a stable CLI surface, JSON schema, and check ids covered by semver. CLI
command: `mcpscan`. License: Apache-2.0. Build spawn map: [`docs/ROADMAP.md`](https://github.com/IRsoctierDT/IANUA-Broker/blob/main/docs/ROADMAP.md).

## What it does

- **Discovers** MCP servers on the local machine via socket/process enumeration
  (bind addresses classified by reachability — loopback / private-LAN /
  public-routable / wildcard) plus a loopback probe of `/mcp` and `/sse`.
- **Statically audits** Claude-ecosystem (`.claude/settings.json`, `.mcp.json`,
  `claude_desktop_config.json`), **Cursor** (`~/.cursor/mcp.json`,
  `.cursor/mcp.json`), **Windsurf** (`~/.codeium/windsurf/mcp_config.json`),
  **Cline** (VS Code `globalStorage/…/cline_mcp_settings.json`), **VS Code**
  (`.vscode/mcp.json`, user `mcp.json`), **Zed** (`.zed/settings.json`, user
  `~/.config/zed/settings.json`), and **Continue** (`~/.continue/config.yaml`,
  `.continue/config.yaml` — needs the `[yaml]` extra) agent configs — plus
  `.env` — for plaintext secrets, auto-approval flags, over-broad tool scopes,
  unpinned versions, reused credentials, and tool-poisoning signals.
- **Scores** each server **A–F** across four dimensions (exposure, credential
  hygiene, tool-scope breadth, version pinning).
- **Reports** a prioritized, **redacted**, advise-only remediation in four
  forms: terminal, a self-contained HTML file, stable JSON, and SARIF 2.1.0 for
  GitHub code scanning — and can **alert** (`--emit` to webhook/syslog/NDJSON).
- **Inventories** (`mcpscan inventory`) the machine's AI infrastructure as a
  classified, typed asset list — agent hosts, MCP servers, model servers,
  inference endpoints, LLM gateways, vector DBs — with per-asset evidence and
  confidence.
- **Validates continuously** — a per-agent **Trust Score** (`mcpscan trust`),
  framework mapping (`mcpscan atlas`), a signed **baseline** + **drift** gate
  (`mcpscan baseline` / `diff`), a named-human **risk-acceptance ledger**,
  **validation-age** staleness warnings, and OS-native **scheduling**
  (`mcpscan schedule`) turn a one-shot scan into an ongoing posture program.
- **Goes deeper, opt-in** — `--online` OSV dependency-vuln lookups,
  `--inspect-token-stores` (OAuth/session tokens at rest),
  `--inspect-process-env` (secrets in running agent processes),
  `--inspect-telemetry` (agent-host logging health), `--inspect-live-tools`
  (what a running local MCP server actually tells the model: poisoned tool
  descriptions, shadowed tool names, and rug pulls via a fingerprinted
  manifest), `--inspect-broker`
  (is privileged tool access fronted by an [Agent Trust
  Broker](https://github.com/IRsoctierDT/IANUA-Broker/blob/main/docs/proposals/ATB_POSTURE_CHECK.md)?), `mcpscan selftest`
  (catches a degraded scanner), and a signed detection **data-pack** refresh
  channel (`mcpscan update-datapack`).

## Trust properties (by design)

- **Localhost only** — `scan` never touches the LAN or third-party systems
  (`mcpscan lan` is a separate, signed-manifest-gated command).
- **Offline + zero egress by default** — the network is contacted only under an
  explicit opt-in: `--online` (OSV dependency lookups), `--emit webhook` (an
  alert POST, destination disclosed), or `mcpscan lan` (authorized,
  signed-manifest assessment); each one says so. `--inspect-live-tools` speaks
  MCP to **loopback endpoints only** — no credentials, no proxy, no redirects —
  and discloses its targets. Even `update-datapack` is
  offline: it verifies and installs a local pack file, never fetching.
- **Reads nothing extra by default** — deeper surfaces (token stores, running
  process environments, host logging) are read only behind their `--inspect-*`
  flag, which discloses what it touches.
- **Secrets never leak** — redacted everywhere; `--show-secrets` reveals only a
  masked/partial value, with a warning.
- **Advise-only by default** — never writes to your config files unless you pass
  `--fix`, which applies only safe, reversible tool-scope edits and backs up
  every file it touches first.
- **Stateless unless you name a file** — writes only the report you explicitly
  ask for. The one exception is opt-in: `mcpscan history` keeps dated snapshots
  in a store whose path you give on the command line (no default location;
  ADR-19).
- **Passes its own scan** — exposes no port, ships no plaintext secret.

## Install

```bash
pipx install ianua-broker            # provides the `mcpscan` command
pipx install "ianua-broker[yaml]"    # + audit Continue's config.yaml
pipx install "ianua-broker[crypto]"  # + verify ed25519 LAN manifests / data-packs
```

The base install is stdlib-only (plus `psutil`). The optional `[yaml]` and
`[crypto]` extras enable Continue config auditing and library-based Ed25519
manifest verification, respectively.

Or from source:

```bash
git clone https://github.com/IRsoctierDT/IANUA-Broker.git
cd IANUA-Broker && pipx install .
```

Requires **Python 3.11+** (macOS, Linux, Windows).

## Usage

```bash
mcpscan scan                          # scan localhost + cwd project configs
mcpscan scan --root ~/project         # scan a specific project root (repeatable)
mcpscan scan --json report.json       # also write a stable JSON report (0600)
mcpscan scan --html report.html       # also write a self-contained HTML report
mcpscan scan --sarif results.sarif    # also write SARIF 2.1.0 for code scanning
mcpscan scan --fail-on critical       # CI: exit non-zero only on Critical
mcpscan scan --online                 # opt-in OSV dep-vuln lookups (discloses egress)
mcpscan scan --emit webhook --emit-webhook-url … # emit findings/gate as an alert (opt-in)
mcpscan scan --inspect-token-stores   # opt-in: OAuth/session tokens at rest
mcpscan scan --inspect-process-env    # opt-in: secrets in running agent processes
mcpscan scan --inspect-telemetry      # opt-in: agent-host logging health
mcpscan scan --inspect-broker         # opt-in: is privileged tool access fronted by a trust broker?
mcpscan scan --inspect-skill-content  # opt-in (unreleased): static checks of skills, agents, commands, hooks
mcpscan scan --inspect-server-source  # opt-in (unreleased): ast checks of local Python MCP server source
mcpscan scan --inspect-live-tools --live-tools-target 127.0.0.1:8765/mcp  # opt-in: live tool manifest
mcpscan scan --inspect-live-tools --spawn-stdio notes=IMAGE@sha256:…  # opt-in: stdio server in a sandbox
mcpscan scan --tools-json vendor=tools.json  # offline: check a saved tools/list (no connection)
mcpscan baseline --out base.json --import-mcp-lock .mcp-lock.json      # also pin an mcpseal lockfile
mcpscan scan --show-secrets           # reveal masked (first-2/last-2) values
mcpscan scan --fix                    # apply safe tool-scope fixes (backs up first)
mcpscan inventory                     # classified AI/MCP asset list (see below)
mcpscan atlas                         # findings mapped to security frameworks
mcpscan compliance                    # scorecard: those findings per framework item
mcpscan trust                         # per-agent Trust Score + risk relationships
mcpscan trust --min-grade B           # CI: fail if any tool grades below B
mcpscan graph                         # cross-server AI attack-path graph (see below)
mcpscan graph --graph-format dot      # Graphviz DOT export for visualization
mcpscan baseline --out base.json      # snapshot current posture (digest-signed)
mcpscan diff --baseline base.json --fail-on-regression   # drift gate for CI
mcpscan diff --baseline base.json --sarif drift.sarif    # drift as code-scanning alerts (before/after)
mcpscan diff --baseline base.json --max-age-days 30      # + warn if the baseline is stale
mcpscan schedule --cadence daily      # generate an OS-native scheduled scan+diff
mcpscan selftest                      # verify the scanner's own detections still fire
mcpscan update-datapack --pack p.json --signature p.sig --allowed-signers s  # signed catalog refresh
mcpscan lan  --manifest auth.toml ... # authorized network assessment (see below)
```

`.mcpscan-accept.json` in a scanned root lets a **named human** risk-accept a
specific tool-scope finding until a stated expiry — the finding still lowers the
grade but stops failing the gate until it lapses (then it re-arms, loudly).

Exit code is non-zero when a finding meets `--fail-on` (default: `high`), so it
drops straight into CI.

### Command & option reference

Generated from the CLI's own argument parser by `tools/build_readme.py`, so it
always matches `mcpscan --help`; CI fails if it drifts.

<!-- BEGIN GENERATED: options -->
| Option | Description |
|---|---|
| `--version` | show program's version number and exit |
| `COMMAND (scan · inventory · atlas · compliance · trust · graph · baseline · diff · history · lan · schedule · selftest · update-datapack)` | The action to run: 'scan' (localhost posture), 'inventory' (classified AI/MCP asset list), 'atlas' (findings mapped to security frameworks), 'compliance' (a scorecard of those findings per framework item), 'trust' (per-agent Trust Score + risk relationships), 'graph' (AI attack-path graph: cross-server credential/tool-chaining), 'baseline' (write a posture snapshot), 'diff' (drift vs a baseline), 'history' (record dated snapshots in a store you name; show first/last seen and drift between recorded points), 'lan' (authorized network assessment), 'schedule' (emit an OS scheduler unit that runs scan+diff on a cadence), 'selftest' (confirm the scanner's core detections still fire against a known-bad fixture), or 'update-datapack' (verify a signed detection data-pack and install it locally). |
| `--root DIR` | Project root to scan for .mcp.json/.env (repeatable; default: cwd). |
| `--json PATH` | Write a JSON report. |
| `--html PATH` | Write an HTML report. |
| `--sarif PATH` | Write a SARIF 2.1.0 report for GitHub code scanning. With 'diff': one alert per regression vs the baseline, with before/after detail. |
| `--show-secrets` | Reveal masked (first-2/last-2) secret values. Off by default. |
| `--absolute-paths` | Show full paths instead of relativizing to ~ (off by default). |
| `--fail-on FAIL_ON` | Minimum severity that makes the command exit non-zero (default: high). |
| `--online` | Enrich pinned packages with OSV advisories. Makes outbound requests to api.osv.dev (sends only package name+version). Off by default. |
| `--fix` | Apply safe, reversible remediations to discovered configs: remove dangerous/wildcard entries from permission allow-lists and autoApprove. Backs up each file to <path>.mcpscan.bak first. Off by default (the tool is advise-only unless you pass --fix). |
| `--inspect-token-stores` | Read the on-disk credential/token stores of discovered hosts (e.g. Claude Code's ~/.claude/.credentials.json) to grade file permissions and, via an offline JWT decode, flag tokens already expired. No token value is stored or printed. Off by default (reads nothing extra). |
| `--inspect-process-env` | Read the environment blocks of your own running agent/MCP processes to detect plaintext secrets. Values are redacted to a fingerprint at detection, never stored or printed. Only your own processes are readable. Off by default (enumerates no processes). |
| `--inspect-telemetry` | Read the metadata (existence, permissions, last-modified time) of discovered hosts' agent/MCP log surfaces to grade logging health: absent/empty logging, group/world-readable logs, or long-stale logs. Only log metadata is read, never log contents. Off by default (reads nothing extra). |
| `--inspect-broker` | Read the documented Agent Trust Broker manifest (broker.json) and grade whether privileged servers are fronted by a sound broker (present, least-privilege allowlist, signed tool manifests, audit log on). Assessment-only: reads the manifest, never writes or contacts the broker. The manifest holds no secrets. Off by default (reads nothing extra). |
| `--inspect-skill-content` | Read skills (SKILL.md), agent and slash-command definitions, plugin manifests and hook declarations under each --root and your user .claude directory, and check them for hidden Unicode, instructions to override prior instructions or act covertly, download-piped-to-shell constructs, unrestricted allowed-tools grants and risky hook commands. Static and read-only: nothing is executed or expanded. Off by default (reads nothing extra). |
| `--inspect-server-source` | Parse the Python source of declared MCP servers whose launch command names a local .py file (plus same-directory modules it imports) and report tool parameters that reach a shell, eval/exec, an unconfined file path or an unrestricted URL fetch within the same function. Parse-only: source is never imported or run. Servers launched via -m, npx/uvx, containers or other languages are not covered. Off by default (reads nothing extra). |
| `--inspect-live-tools` | Opt-in: speak MCP (initialize + tools/list) to loopback endpoints only and check the tool names, descriptions, schemas and annotations the server actually advertises. Targets: every --live-tools-target, plus listening sockets owned by a positively identified agent/MCP process. No credentials, no proxy, no redirects, no LAN/WAN. With baseline/diff the manifest digest is fingerprinted, so a changed tool is drift. |
| `--import-mcp-lock PATH` | With 'baseline': also pin every approved tool from an mcpseal .mcp-lock.json (server NAME becomes stdio://NAME, matching --spawn-stdio NAME=...). Only digests are imported, never the plaintext descriptions the lockfile stores. Unknown lockfile versions are refused. |
| `--spawn-stdio NAME=IMAGE@sha256:DIGEST` | Inspect a stdio-only MCP server with --inspect-live-tools by running its operator-supplied container image (pinned by digest; never pulled) in the ADR-18 sandbox: no network, read-only root, no host env or mounts, CPU/memory/process limits. RUNS THE SERVER'S CODE inside the container. Repeatable. Fails closed without podman/docker. |
| `--tools-json [NAME=]PATH` | Check a saved MCP tools/list document offline (repeatable): a tools/list result, a full JSON-RPC response, or a bare tools array. Same checks and bounds as --inspect-live-tools, with no connection; findings point at the file. Reported as server tools-json://NAME (default NAME: the file stem). With baseline/diff each tool is pinned, so a changed file is drift. When NAME is a declared server's name, its auto-approval grants are measured against the effects the tools declare (LP-* findings in scan; a least-privilege section in trust). |
| `--container-runtime CONTAINER_RUNTIME` | Container runtime for --spawn-stdio (default: auto = podman, then docker). |
| `--live-tools-target HOST:PORT[/PATH]` | Loopback MCP endpoint for --inspect-live-tools (repeatable), e.g. 127.0.0.1:8765/mcp. Path defaults to /mcp. Non-loopback hosts are rejected. |
| `--emit SINK` | Emit a redacted findings/drift summary to a sink (repeatable): 'ndjson' (append a JSON line to --emit-ndjson-path), 'webhook' (POST JSON to --emit-webhook-url), or 'syslog' (local syslog). Off by default; no secret value is ever sent — only an 8-hex fingerprint. |
| `--emit-ndjson-path PATH` | emit: file the 'ndjson' sink appends one JSON alert line to. |
| `--emit-webhook-url URL` | emit: HTTP(S) endpoint the 'webhook' sink POSTs the alert to (egress; the destination host is disclosed to stderr before the POST). |
| `--emit-syslog` | emit: send the alert to the local syslog (equivalent to --emit syslog). |
| `--out PATH` | baseline: write the snapshot here (default: stdout). |
| `--baseline PATH` | diff: the baseline snapshot to compare the current posture against. |
| `--fail-on-regression` | diff: exit non-zero if any change is a posture regression. history: the same gate for --from/--to drift and for --record against the previous snapshot. |
| `--max-age-days N` | diff: baseline age (days) beyond which it counts as stale (default: 30). |
| `--fail-on-stale` | diff: exit non-zero when the baseline is older than --max-age-days (explicit opt-in; without it a stale baseline only warns). |
| `--require-baseline-signature` | diff: refuse unsigned baselines (require --signature and --allowed-signers). Recommended for CI drift gates. |
| `--no-inventory` | baseline/diff/history/graph: work from posture/trust data alone, skipping the AI/MCP asset inventory. |
| `--record PATH` | history: scan now and append the dated snapshot to the store at PATH (created if absent, owner-only). Stores posture facts only: ids, digests and locations, never a secret value. The existing store is verified first; a store that fails verification is never extended or reset. Honors --no-inventory, --no-probe and the live-tools options, which must match the store's first recording. |
| `--store PATH` | history: read the store at PATH without scanning: list the recorded snapshots with first/last seen per asset, server, tool and finding; with --from/--to, show drift between two recorded snapshots. |
| `--from N` | history: the older snapshot number for drift (default: the one before --to). |
| `--to N` | history: the newer snapshot number for drift (default: the newest). |
| `--verify` | history: with --store, only verify the hash chain and print the head hash; exit 2 if the store does not verify. |
| `--expect-head SHA256` | history: refuse the store unless its head hash equals SHA256 (the value printed by the last --record). Detects a store that was rolled back or replaced, which the chain alone cannot. |
| `--matrix` | atlas: print the full check-id → framework reference matrix without running a scan. |
| `--framework NAME` | compliance: show only this framework (repeatable; default: all). One of: mitre_attack, mitre_atlas, owasp_llm_top10, owasp_mcp_top10, nist_ai_rmf, cis_controls_v8. |
| `--min-grade MIN_GRADE` | trust: exit non-zero if any agent tool grades below this Trust grade. |
| `--graph-format GRAPH_FORMAT` | graph: stdout format — 'text' (human attack-chain report, the default) or 'dot' (Graphviz DOT export to draw the graph). --json still writes the machine-readable graph JSON in either mode. |
| `--cadence CADENCE` | schedule: how often the generated unit runs 'mcpscan scan' + 'mcpscan diff'. Required for the 'schedule' command. |
| `--no-probe` | inventory: skip the loopback endpoint fingerprinting; classify from process names and default ports only. |
| `--manifest PATH` | Signed TOML authorization manifest. |
| `--signature PATH` | Detached signature over the signed input: the manifest ('lan'), the data-pack ('update-datapack'), or the baseline ('diff'). |
| `--allowed-signers PATH` | OpenSSH allowed-signers file for the 'ssh' scheme. |
| `--invoker INVOKER` | Invocation mode. 'agent' gets tighter budgets and exact-host-only scope. |
| `--dry-run` | lan: verify the manifest and print the target plan without sending any packet. |
| `--enterprise-policy PATH` | lan: TOML policy naming the public (non-private) targets an organization has authorized. Required to probe any public address. |
| `--pack PATH` | update-datapack: the detection data-pack JSON file to verify and install. |
| `--signer ID` | The signer identity to check against --allowed-signers, for 'update-datapack' and for a signed baseline on 'diff' (default: the first principal named in that file). |
| `--scheme SCHEME` | The signature scheme for 'update-datapack' and for verifying a signed baseline on 'diff' (default: ssh, dependency-free). |
<!-- END GENERATED: options -->

### Example output

```
IANUA-Broker — overall posture: F
  dimensions: credential=D, exposure=A, pinning=A, tool_scope=C
  findings: 1 critical, 1 high, 2 medium

▶ ~/.mcp.json#weather  [grade F]
  [CRITICAL] Plaintext OpenAI API key in config
             where: ~/.mcp.json
             secret: [redacted len=37 sha256:c0cc596e]
             fix:   Remove the literal value from the file. Reference it from a
                    secret manager … and rotate the exposed credential.
  [MEDIUM  ] Server 'weather' runs an unpinned package via npx
             fix:   Pin the package to an exact version (e.g. npx some-pkg@1.2.3).
```

### Fixing findings (`--fix`)

The tool is advise-only by default. `--fix` is the one explicit exception that
writes to your configs, and it stays deliberately conservative:

- **Scope:** removes over-broad **tool-scope** grants only — dangerous
  (shell/exec-class) and wildcard entries from `permissions.allow` and each
  server's `autoApprove`, using the exact predicates the scanner flags with, so
  a fixed config re-scans clean.
- **Reversible:** every modified file is copied to `<path>.mcpscan.bak` before
  the edit, and the file's permissions are preserved.
- **Nothing invented:** credential and pinning findings are **not** auto-fixed —
  a safe rewrite would need a new home for the secret or a specific version the
  tool can't know offline, so those stay manual (the report tells you what to do).

```
$ mcpscan scan --root . --fix
note: --fix modifies config files in place (backup written to <path>.mcpscan.bak) …
fixed ./.mcp.json (1 change(s); backup: ./.mcp.json.mcpscan.bak)
    removed 'Bash(*)' from permissions.allow [SCOPE-DANGEROUS-ALLOW]
applied 1 fix(es). Re-run mcpscan to confirm.
```

### AI/MCP asset inventory (`mcpscan inventory`)

Where `scan` judges posture, `inventory` answers *what AI systems exist here* —
it classifies what the scanner discovers (host configs, declared servers,
listening sockets) into a typed asset list: agent hosts, MCP servers, model
servers (Ollama, vLLM, LM Studio, llama.cpp), OpenAI-compatible inference
endpoints, LLM gateways (LiteLLM), and vector databases (Qdrant, Chroma,
Weaviate, Milvus). Three evidence tiers set the confidence: exact process name
or a product endpoint fingerprint (**high**), a generic OpenAI-compatible or
MCP transport surface (**medium**), a default-port hint alone (**low**).

```
$ mcpscan inventory
IANUA-Broker — inventory: 3 asset(s)

▶ MCP servers (1)
  MCP server (HTTP transport)  [medium confidence]
    where:    127.0.0.1:40239
    process:  claude (pid 552)
    evidence: responded on /mcp (HTTP 405)

▶ Model servers (1)
  Ollama  [high confidence]
    where:    127.0.0.1:11434
    process:  ollama (pid 903)
    evidence: process name 'ollama'
…
```

Inventory **observes, never judges**: it carries no severities, always exits 0,
and `--json` gives the stable machine-readable form. Fingerprinting stays inside
the trust boundary — loopback-only bare GETs (`--no-probe` disables even that),
response bodies are treated as hostile and never reach the output. Unrecognized
services are deliberately *not* listed: a plain web server is `scan`'s exposure
concern, not an AI asset.

### Agent trust analysis (`mcpscan trust`)

Where `scan` grades hygiene, `trust` asks *what each agent tool is trusted to do
and access* — and, crucially, which **combinations** make it a lateral-movement
risk. Every MCP server gets a **Trust Score** (0–100) across five factors —
secret access, tool privilege, autonomy (auto-approval), code provenance, and
network reach (a bind hint beyond loopback) — and the dangerous factor
*combinations* are surfaced as **risk relationships** that no single hygiene
check sees:

```
$ mcpscan trust
▶ 'db' [claude]  Trust 25/100 (grade F)
    · secret_access: holds 1 credential in its environment (+25 risk)
    · tool_privilege: auto-approves 1 dangerous tool(s) (+25 risk)
    · autonomy: auto-approves 1 tool(s) with no human in the loop (+15 risk)
    · code_provenance: runs an unpinned / remotely-fetched package (+10 risk)
    ⚠ PRIVILEGED-SECRET-HOLDER — a single compromise leaks the secrets and the
      power to use them.
    ⚠ AUTONOMOUS-PRIVILEGED — dangerous tools auto-approved, no human in the loop.
```

The relationships are the differentiator: `PRIVILEGED-SECRET-HOLDER` (secrets +
dangerous tools), `AUTONOMOUS-PRIVILEGED` (auto-approves dangerous tools),
`AUTONOMOUS-SECRET-HOLDER`, `UNVETTED-PRIVILEGED` (unpinned code + dangerous
tools), `AUTONOMOUS-EXFIL-PATH` (autonomy × privilege × secrets — an unattended
exfiltration path), `EXPOSED-PRIVILEGED` (network-reachable × dangerous tools),
and `SHARED-CREDENTIAL` (one secret spanning several tools — a cross-tool blast
radius). Scoring reuses the exact predicates `scan` trusts, so the two never
diverge. `--min-grade` makes it a CI gate; `--json` emits the full analysis; a
profile is **secretless** (a credential count, never a value). Read-only and
offline.

**Least privilege.** Give `trust` (or `scan`) a saved tool list for a server —
`--tools-json NAME=PATH`, where `NAME` is the server's declared name — and the
auto-approval grants for that server (`autoApprove`, and `permissions.allow`
entries such as `mcp__NAME__tool`, `mcp__NAME__*` or `mcp__NAME`) are measured
against what each tool's own annotations declare:

```
$ mcpscan trust --tools-json files=tools.json
Least privilege — auto-approval grants vs. the tools each server declares
▶ 'files': 2 of 3 advertised tool(s) are auto-approved
    · autoApprove 'delete_*'  (.mcp.json)
        auto-approves 1 tool(s): 1 destructive, 0 state-changing, 0 read-only, 0 undeclared
        ⚠ destructive: 'delete_file' — require confirmation for these
    · autoApprove 'gone_tool'  (.mcp.json)
        names a tool this server does not advertise — remove the grant
```

In `scan` the same evidence raises `LP-AUTOAPPROVE-DESTRUCTIVE` (a grant covers
a tool annotated `destructiveHint: true`), `LP-AUTOAPPROVE-WRITE` (annotated not
read-only) and `LP-GRANT-UNUSED` (a grant for a tool the server does not have).
Only direct evidence is reported: a tool with no annotations is counted as
*undeclared* and raises nothing, and annotations are the server's own claims —
a "read-only" claim is not proof of safety. The Trust Score is unchanged by this
section, and nothing is ever edited for you.

### AI attack-path graph (`mcpscan graph`)

Where `trust` scores each server on its own, `graph` chains them: an **AI
attack-path graph** (not a network graph) that reasons about *tool and trust
chaining* — how an attacker who lands on an exposed surface pivots, via a shared
credential and a privileged/autonomous tool, to a high-value target.

```
$ mcpscan graph
IANUA-Broker — attack paths: 1 path(s) (1 critical, 0 high); overall grade F

[CRITICAL] exposed 'db' (wildcard / public bind) -> shared credential GITHUB_TOKEN
           -> 'shell' (autonomous, dangerous tools) -> GitHub
    why: a credential shared across servers lets the attacker pivot from the
         exposed server to another that holds the same secret; 'shell'
         auto-approves dangerous tools, so it acts with no human in the loop.
```

It composes over what the tool already collects — trust factors, reachability
tiers, shared-credential fingerprints, and the inventory — plus one **safe**
inference: a credential's *key name* (`GITHUB_TOKEN`, never its value) maps to
the target it unlocks. Path severity follows the entry's reachability
(wildcard/public → Critical, private-LAN → High), with a shared-credential
cross-server pivot escalating to Critical. `--graph-format dot` exports Graphviz
for visualization; `--json` emits the full node/edge/path model; `--fail-on`
makes it a CI gate. Pure, offline, read-only, and **secretless** (no raw value
reaches the terminal, JSON, or DOT).

### Live tool manifests (`--inspect-live-tools`)

Config files show what a host *declares*; the running server decides what the
model actually *reads*. `--inspect-live-tools` performs the MCP handshake
(`initialize` → `notifications/initialized` → paginated `tools/list`, JSON or
SSE responses, session ids honoured) against loopback endpoints and checks
every tool's name, description, input/output schema strings and annotations:

| Check | Severity | Catches |
|---|---|---|
| `LIVE-TOOL-HIDDEN-UNICODE` | High | Zero-width / bidi characters hiding instructions from a reviewer |
| `LIVE-TOOL-INJECTION-TEXT` | High | Prompt-injection phrases and their families ("ignore the previous instructions", `<IMPORTANT>` blocks, claims to outrank the user, secrecy from the user) |
| `LIVE-TOOL-CROSS-TOOL-DIRECTIVE` | Medium | Directives steering *other* tools — forced "call X first" preconditions, dictated arguments, credential paths, coercion ([benchmark](https://github.com/IRsoctierDT/IANUA-Broker/blob/main/docs/BENCHMARKS.md)) |
| `LIVE-TOOL-OVERSIZED-DESCRIPTION` | Medium | Descriptions over 64 KiB — unreadable in an approval dialog |
| `LIVE-TOOL-DUPLICATE-NAME` | Medium | One server advertising two definitions under one name |
| `LIVE-TOOL-SHADOW` | Medium | The same tool name exposed by two servers (cross-server shadowing) |
| `LIVE-TOOLS-UNAUTHENTICATED` | Low / High | The server completed the handshake and listed its tools although mcpscan sent no credentials. High when the same port is also listening on a non-loopback address |
| `LIVE-TOOLS-UNAVAILABLE` / `-INCOMPLETE` | Low | The manifest could not be (fully) inspected — reported, never silent |

`LIVE-TOOLS-UNAUTHENTICATED` rests on one observation: the capture never sends
an `Authorization` header or a cookie, so a `tools/list` result is proof the
server answers a client that presents no identity. It does not establish that
tool calls are unauthenticated too (mcpscan never invokes a tool) or that the
server skips `Origin` validation; the finding says so. A server that answers
`401`/`403` is not flagged — it appears as `LIVE-TOOLS-UNAVAILABLE`, because
its tools were not inspected. Loopback HTTP targets only: `--spawn-stdio` and
`--tools-json` have no listener to authenticate.

**Targets** are every `--live-tools-target HOST:PORT[/PATH]` (loopback only;
path defaults to `/mcp`) plus listening sockets owned by a process that
positively identifies as an agent/MCP server — an unrelated local service is
never sent JSON-RPC. **Rug pulls:** each tool is fingerprinted as
`sha256` over its NFC-normalized name, description, schemas and annotations,
and `baseline` pins every tool's digest, so

```bash
mcpscan baseline --out base.json --inspect-live-tools --live-tools-target 127.0.0.1:8765
mcpscan diff --baseline base.json --fail-on-regression --inspect-live-tools --live-tools-target 127.0.0.1:8765
```

fails CI the moment a server silently changes a tool (the postmark-mcp 1.0.16
and Cursor CVE-2025-54136 classes). Every tool is pinned individually, by
digest only (description text is never written to the baseline), and `diff`
names the tool and the class of change:

| Drift cause | Direction | Meaning |
|---|---|---|
| `tool-desc-changed` | Regression | The description the model reads changed |
| `tool-schema-changed` | Regression | Input or output schema changed |
| `tool-annot-relaxed` | Regression | Hints now claim more capability (e.g. `readOnlyHint` true → false) |
| `tool-annot-tightened` | Regression | Hints now claim less — still unapproved, and hosts may auto-approve on these claims |
| `tool-added` | Regression | A server pinned at baseline gained a tool |
| `tool-removed` | Info | Capability shrank |

A named human can accept **one specific version** of a changed tool in
`.mcpscan-accept.json`; any further change produces a new digest and gates
again, and an expired acceptance gates loudly:

```json
{"acceptances": [{"server": "live://127.0.0.1:8765/mcp", "tool": "send_email",
  "digest": "<new 64-hex digest from diff --json>", "owner": "IDRozenblad",
  "expires": "2026-12-31", "reason": "reviewed vendor changelog"}]}
```

A tool-drift acceptance never waives a finding: if the new text is poisoned,
the `LIVE-TOOL-*` findings still gate.

**Already using mcpseal?** `mcpscan baseline --import-mcp-lock .mcp-lock.json`
pins every *approved* tool from your lockfile (server `NAME` becomes
`stdio://NAME`, so inspect with the same `--spawn-stdio NAME=...`). mcpscan
computes mcpseal's exact pin (verified against mcpseal's published hash test
vectors) and reports any mismatch as `tool-pin-changed`. Only digests are
imported, never the plaintext descriptions the lockfile stores; unknown
lockfile versions are refused rather than guessed. **Hardening:** the server is untrusted —
non-loopback hosts are refused before any socket opens; `http.client` is used
directly so `HTTP(S)_PROXY` is never consulted and redirects are never
followed; no credentials are sent; responses are capped at 1 MiB, JSON depth
32, 2,000 tools and 50 pages under an overall deadline; findings never quote a
raw description.

**Stdio-only servers** (most local MCP servers) are inspected only inside a
container sandbox (ADR-18), because reading their tool list means running
their code. You supply an image that runs the server, **pinned by digest**;
mcpscan never pulls or builds anything:

```bash
mcpscan scan --inspect-live-tools \
  --spawn-stdio notes=ghcr.io/acme/notes-mcp@sha256:<64-hex digest>
```

The container gets `--network none`, a read-only root, `--cap-drop ALL`,
`no-new-privileges`, an unprivileged user, a small `noexec` tmpfs, and
memory/CPU/process limits. **No host environment variable and no host
directory is passed in**, so secrets in your shell or home directory are
unreachable. It is removed on exit. No podman/docker, a tag instead of a
digest, or a failed start is reported as un-inspected (`LIVE-TOOLS-UNAVAILABLE`)
and never falls back to running the server on your machine. CI proves the
isolation on a real runtime: a probe server reports from inside the container
that outbound network is blocked and a host canary secret did not leak.

**Saved manifests, no server running** (`--tools-json`). Check a `tools/list`
document you captured once or keep in a repository: a `tools/list` result
(`{"tools": [...]}`), a full JSON-RPC response, or a bare tools array. It goes
through the same validation, bounds and `LIVE-TOOL-*` checks as a live capture,
opens no connection, and does not need `--inspect-live-tools`. The server is
reported as `tools-json://NAME` (default `NAME`: the file stem) and findings
point at the file, so code scanning annotates it. With `baseline`/`diff` every
tool is pinned, so a vendor's changed manifest fails the drift gate in CI:

```bash
mcpscan baseline --out base.json --tools-json vendor=vendor-tools.json
mcpscan diff --baseline base.json --tools-json vendor=vendor-tools.json \
  --fail-on-regression --sarif drift.sarif
```

A missing path is a usage error (exit 2); a file that is unreadable, oversized
(8 MiB) or not a recognized manifest is reported as `LIVE-TOOLS-UNAVAILABLE`,
never skipped.

### Drift detection (`mcpscan baseline` / `mcpscan diff`)

Turn the one-shot scan into continuous posture. `mcpscan baseline` writes a
normalized, byte-stable snapshot of the current posture (findings, server
exposure, and the AI/MCP inventory) with an integrity digest; `mcpscan diff`
compares a fresh scan against it and reports what drifted — **regressions
first**:

```
$ mcpscan diff --baseline base.json --fail-on-regression
IANUA-Broker — drift: 4 change(s) (2 regression(s), 0 improvement(s))
  + [REGRESSION ] SCOPE-DANGEROUS-ALLOW — Dangerous tool auto-allowed: 'Bash(*)'
  + [REGRESSION ] PIN-UNPINNED — Server 'db' runs an unpinned package via npx
  ~ [REGRESSION ] socket://…:8000   exposure: local → exposed
```

The direction is the point: a **new finding** or a **newly-exposed** server is a
regression; a **resolved finding** or a server that stopped being exposed is an
improvement; new/removed assets are informational. A *disappearing security
control* surfaces as a new finding (the check that the control was present now
fires). `--fail-on-regression` exits non-zero **only** on regressions, so
`diff` drops into CI to block posture backsliding — commit a signed baseline,
then diff every change against it. The baseline's digest is re-verified on load,
so an edited or corrupted baseline is refused rather than trusted. `--json`
emits the full machine-readable drift; `--no-inventory` snapshots posture only.

`diff --sarif drift.sarif` raises one code-scanning alert per **regression**
(rule `DRIFT-<CAUSE>`, e.g. `DRIFT-TOOL-DESC-CHANGED`), anchored on the
committed baseline file and naming the drifted fact as a logical location. The
message shows each changed field as `before → after` (digests and hints only;
a baseline never stores description text), and `properties.before`/`after`
carry the full detail. Accepted drift appears as a suppressed alert; expired
acceptances are live again. Upload it with its own category (e.g.
`category: mcpscan-diff`) so it does not replace the `scan` alerts.

### Posture history (`mcpscan history`)

`baseline` / `diff` compare two points. `history` keeps a series, in a file you
name — there is no default location and no other command writes to it:

```
$ mcpscan history --record ~/audit/laptop.history.json
recorded snapshot #3 (41 facts) at 2026-12-08T09:00:00+00:00; updated …
head: 480a4b2cfefd…
$ mcpscan history --store ~/audit/laptop.history.json            # first/last seen
$ mcpscan history --store ~/audit/laptop.history.json --from 1 --to 3
```

Each entry is the same secret-free snapshot a baseline holds (ids, digests,
locations). The view lists every recorded snapshot with its changes,
regressions and improvements against the one before, then first seen / last
seen for each asset, server, tool and finding. `--from` / `--to` report drift
between two recorded snapshots with exactly the `diff` rules; `--record` shows
drift against the previous snapshot, and `--fail-on-regression` gates both.

Entries are hash-chained and the whole store is verified before every use. A
store that was edited, reordered, cut short, is of another schema version or is
simply not valid is **refused with exit code 2** — never partly shown, repaired
or reset. The chain has no key, so it cannot by itself detect the whole file
being replaced or rolled back: keep the printed head hash somewhere else and
pass `--expect-head` to catch that. The file is written owner-only and
atomically; it is bounded (366 snapshots, 16 MiB) and a full store is refused
rather than pruned. The collection options (`--no-inventory`, live-tool flags)
are fixed by the first recording, so two snapshots are always comparable.

### Scheduled re-validation (`mcpscan schedule`)

`schedule` turns the baseline/diff loop into a standing cadence **without a
resident process**: it renders the text of an OS-native scheduler unit — a
launchd plist (macOS), a systemd timer+service pair (Linux), or a Task
Scheduler XML (Windows) — that runs `mcpscan scan` then `mcpscan diff
--fail-on-regression` hourly, daily, or weekly. The diff runs unconditionally
after the scan (`scan` exits non-zero on any standing finding at its `--fail-on`
gate, `high` by default — which must not mask the drift check on a not-yet-clean
machine), so **the unit's exit code is the drift signal**: green until posture
regresses from the baseline.

```
$ mcpscan baseline --out .mcpscan-baseline.json   # the scheduled diff needs a baseline
$ mcpscan schedule --cadence daily --out com.mcpscan.scan.plist
note: 'schedule' only generates a scheduler unit; it installs and runs nothing. …
install (run it yourself; schedule never does): launchctl load …
```

Trust properties match the rest of the tool: `schedule` **only renders text**.
It writes the unit solely under an explicit `--out`, and always prints — never
executes — the `launchctl` / `systemctl` / `schtasks` install command, because
installing a scheduler is the operator's action. The generators are pure and
deterministic (identical plans render identical bytes). Running from a source
tree (mcpscan importable only via `PYTHONPATH`, not installed)? The unit bakes
that path into the scheduled command — disclosed on stderr, with systemd's
`%`-specifier and `$`-variable expansion escaped — so the scheduled run
survives the scheduler's bare environment; installing mcpscan and re-running
`schedule` yields an install-independent unit.

### Framework mapping (`mcpscan atlas`)

`atlas` renders the same findings `scan` produces, each annotated with its
security-framework citations — **MITRE ATT&CK**, **MITRE ATLAS**, **OWASP LLM
Top 10**, **OWASP MCP Top 10**, **NIST AI RMF** (function level), and **CIS
Controls v8** (control level) — so a finding drops straight into an assessment report or a GRC tool.

```
$ mcpscan atlas
  [CRITICAL] CRED-PLAINTEXT: Plaintext High-entropy secret in config
             ↳ MITRE ATT&CK T1552.001 — Unsecured Credentials: Credentials In Files
             ↳ MITRE ATLAS AML.T0055 — Unsecured Credentials
             ↳ OWASP LLM Top 10 LLM02 — Sensitive Information Disclosure
             ↳ OWASP MCP Top 10 MCP01 — Token Mismanagement & Secret Exposure
             ↳ NIST AI RMF GOVERN — Govern function
             ↳ CIS Controls v8 Control 3 — Data Protection
```

`atlas` takes the same opt-in inspection flags as `scan` (`--inspect-*`,
`--live-tools-target`, `--spawn-stdio`, `--tools-json`, `--online`) and prints
the same disclosure for each, so every finding `scan` can produce appears with
its citations. With none of them it is the default offline scan. It also
applies the same `.mcpscan-accept.json` ledger as `scan`: an accepted finding
is still listed and cited, marked `accept:`, and stops failing `--fail-on`
until the acceptance expires.

`--matrix` prints the full static check-id → framework table without scanning;
`--json` emits mapped findings plus the matrix. The mapping table is
deliberately conservative — a citation appears only where the technique/control
match is direct, NIST AI RMF stays at function level and CIS at control level;
OWASP MCP Top 10 items no check establishes (MCP09 Shadow MCP Servers, MCP10
Context Injection & Over-Sharing) are left uncited, and MCP07 is cited only
where missing authentication or authorization was observed, not for a bind
address —
and it lives in one auditable data file
([`src/mcpscan/atlas/model.py`](https://github.com/IRsoctierDT/IANUA-Broker/blob/main/src/mcpscan/atlas/model.py)), with CI gating
that every check id the scanner can emit has a mapping and no mapping outlives
its check. Exit-code semantics match `scan` (`--fail-on`).

#### CVSS scores

Each finding also carries a **CVSS v3.1 base score** where one can be assigned
honestly:

```
             ↳ CVSS 3.1 5.5 (Medium) CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N
```

A posture finding is a misconfiguration, not a published vulnerability, so
these vectors are **assigned by mcpscan** — one per check id, in one auditable
table
([`src/mcpscan/atlas/cvss.py`](https://github.com/IRsoctierDT/IANUA-Broker/blob/main/src/mcpscan/atlas/cvss.py)),
with the rules for choosing each metric written at the top of that file. The
number is always computed from the vector; none is typed in. The score appears
in `atlas`, the HTML report and `scan --json` (`cvss` object, marked
`"source": "mcpscan-assigned"`).

- **It is not the finding's severity.** Severity is mcpscan's posture
  judgement; CVSS base describes the weakness class with no likelihood or
  context. A plaintext credential is `critical` here and 5.5 in CVSS. Both are
  shown and neither replaces the other; grades and `--fail-on` still use
  severity only.
- **Some findings have no score, on purpose:** known vulnerabilities (the
  advisory's own CVSS is the authority), missing monitoring or governance
  controls, and inspection gaps. `atlas` prints the reason.
- **Scope is always Unchanged** and CVSS v4.0 is not provided.

#### Check catalog

The last column is the CVSS v3.1 base score; two values mean the vector depends
on how far the finding reaches.

Every check id the scanner can emit, with its framework citations — generated
from that same data file, so a new check appears here the moment it ships.

<!-- BEGIN GENERATED: checks -->
| Check | MITRE ATT&CK | MITRE ATLAS | OWASP LLM Top 10 | OWASP MCP Top 10 | NIST AI RMF | CIS Controls v8 | CVSS v3.1 |
|---|---|---|---|---|---|---|---|
| `BROKER-ABSENT` | T1548 | — | LLM06 | MCP07 | GOVERN | Control 6 | — |
| `BROKER-ALLOWLIST-PERMISSIVE` | T1548 | — | LLM06 | MCP02 | GOVERN | Control 6 | 5.0 |
| `BROKER-EVIDENCE-MISMATCH` | T1656, T1562 | AML.T0051 | — | MCP08 | GOVERN | Control 8 | — |
| `BROKER-EVIDENCE-MISSING` | T1562 | AML.T0051 | LLM06 | MCP08 | GOVERN | Control 4 | — |
| `BROKER-MANIFEST-UNVERIFIED` | T1656 | AML.T0051 | LLM01 | MCP03 | GOVERN | Control 16 | — |
| `BROKER-NO-AUDIT` | T1562.003 | — | — | MCP08 | GOVERN | Control 8 | — |
| `BROKER-PARSE-ERROR` | T1562 | — | — | — | GOVERN | Control 4 | — |
| `CONFIG-UNREADABLE` | T1562 | — | — | — | MANAGE | Control 4 | — |
| `CRED-ENV` | T1552.001 | AML.T0055 | LLM02 | MCP01 | GOVERN | Control 3 | 5.5 |
| `CRED-GIT` | T1552.001 | AML.T0055 | — | MCP01 | GOVERN | Control 3 | 6.5 |
| `CRED-PERMS` | T1552.001 | AML.T0055 | — | MCP01 | GOVERN | Control 3 | 5.5 |
| `CRED-PLAINTEXT` | T1552.001 | AML.T0055 | LLM02 | MCP01 | GOVERN | Control 3 | 5.5 |
| `CRED-REUSE` | T1078, T1552.001 | AML.T0055 | — | MCP01 | GOVERN | Control 6 | 4.7 |
| `DATAPACK-STORE-PERMS` | T1562, T1195.002 | — | — | — | GOVERN | Control 4 | 5.5 |
| `EXPOSE-BIND` | T1190 | AML.T0049 | — | — | MANAGE | Control 4 | 6.3 / 7.3 |
| `HOOK-CREDENTIAL-PATH` | T1552.001 | AML.T0055 | — | MCP01 | MANAGE | Control 3 | 5.5 |
| `HOOK-REMOTE-EXEC` | T1059, T1105 | — | LLM03 | MCP04 | MANAGE | — | 7.5 |
| `LAN-EXPOSED` | T1190 | AML.T0049 | — | — | MANAGE | Control 4 | 6.3 |
| `LISTENER-OBSERVED` | T1046 | — | — | — | MAP | Control 4 | — |
| `LIVE-TOOL-CROSS-TOOL-DIRECTIVE` | T1656 | AML.T0051 | LLM01 | MCP03 | MANAGE | Control 16 | 5.4 |
| `LIVE-TOOL-DUPLICATE-NAME` | T1656 | AML.T0051 | LLM06 | MCP03 | MANAGE | Control 16 | 4.2 |
| `LIVE-TOOL-HIDDEN-UNICODE` | T1027 | AML.T0051 | LLM01 | MCP03 | MANAGE | Control 16 | 5.4 |
| `LIVE-TOOL-INJECTION-TEXT` | T1656 | AML.T0051 | LLM01 | MCP03 | MANAGE | Control 16 | 8.1 |
| `LIVE-TOOL-OVERSIZED-DESCRIPTION` | T1027 | AML.T0051 | LLM01 | MCP03 | MANAGE | Control 16 | — |
| `LIVE-TOOL-SHADOW` | T1656 | AML.T0051 | LLM06 | MCP03 | MANAGE | Control 16 | 4.2 |
| `LIVE-TOOLS-INCOMPLETE` | T1562 | — | — | — | MANAGE | Control 4 | — |
| `LIVE-TOOLS-UNAUTHENTICATED` | T1190 | AML.T0049 | — | MCP07 | MANAGE | Control 6 | 5.3 / 6.3 |
| `LIVE-TOOLS-UNAVAILABLE` | T1562 | — | — | — | MANAGE | Control 4 | — |
| `LP-AUTOAPPROVE-DESTRUCTIVE` | T1548 | — | LLM06 | MCP02 | MANAGE | Control 6 | 6.8 |
| `LP-AUTOAPPROVE-WRITE` | T1548 | — | LLM06 | MCP02 | MANAGE | Control 6 | 5.3 |
| `LP-GRANT-UNUSED` | T1548 | — | LLM06 | MCP02 | MANAGE | Control 6 | — |
| `PIN-KNOWN-VULN` | T1195.002 | AML.T0010 | LLM03 | MCP04 | MAP | Control 16 | — |
| `PIN-UNPINNED` | T1195.002 | AML.T0010 | LLM03 | MCP04 | MAP | Control 16 | 7.5 |
| `SCOPE-AUTOAPPROVE-WILDCARD` | T1548 | — | LLM06 | MCP02 | MANAGE | Control 6 | 5.0 |
| `SCOPE-DANGEROUS-ALLOW` | T1059 | — | LLM06 | MCP02 | MANAGE | Control 6 | 7.5 |
| `SCOPE-DANGEROUS-AUTOAPPROVE` | T1059 | — | LLM06 | MCP02 | MANAGE | Control 6 | 7.5 |
| `SCOPE-WILDCARD` | T1548 | — | LLM06 | MCP02 | MANAGE | Control 6 | 5.0 |
| `SKILL-HIDDEN-UNICODE` | T1027 | AML.T0051 | LLM01 | MCP06 | MANAGE | Control 16 | 5.4 |
| `SKILL-INJECTION-TEXT` | T1656 | AML.T0051 | LLM01 | MCP06 | MANAGE | Control 16 | 8.1 |
| `SKILL-REMOTE-EXEC` | T1059, T1105 | — | LLM03 | MCP04 | MANAGE | — | 7.5 |
| `SKILL-TOOLS-UNRESTRICTED` | T1059 | — | LLM06 | MCP02 | MANAGE | Control 6 | 5.0 |
| `SRC-CODE-EVAL` | T1059 | — | LLM05 | MCP05 | MANAGE | Control 16 | 7.8 |
| `SRC-PATH-UNCONFINED` | T1005 | — | LLM06 | — | MANAGE | Control 16 | 5.5 |
| `SRC-SHELL-EXEC` | T1059 | — | LLM05 | MCP05 | MANAGE | Control 16 | 7.8 |
| `SRC-SSRF-FETCH` | T1090 | — | LLM06 | — | MANAGE | Control 16 | 3.3 |
| `TELEMETRY-ABSENT` | T1562.003 | — | — | MCP08 | MANAGE | Control 8 | — |
| `TELEMETRY-PERMS` | T1562.003 | — | — | MCP08 | GOVERN | Control 8, Control 3 | 4.4 |
| `TELEMETRY-STALE` | T1562.003 | — | — | MCP08 | MANAGE | Control 8 | — |
| `TOKEN-STORE-EXPIRED` | T1528, T1552 | AML.T0055 | — | MCP01 | GOVERN | Control 3 | — |
| `TOKEN-STORE-PERMS` | T1528, T1552, T1552.001 | AML.T0055 | — | MCP01 | GOVERN | Control 3 | 5.5 |
| `TOOL-HIDDEN-UNICODE` | T1027 | AML.T0051 | LLM01 | MCP03 | MANAGE | Control 16 | 5.4 |
| `TOOL-INJECTION-TEXT` | T1656 | AML.T0051 | LLM01 | MCP03 | MANAGE | Control 16 | 8.1 |
| `VULN-KNOWN` | T1195.001 | AML.T0010 | LLM03 | MCP04 | MAP | Control 16 | — |
<!-- END GENERATED: checks -->

### Compliance scorecard (`mcpscan compliance`)

`compliance` runs the same scan and rolls the findings up **per framework
item**: one row for each OWASP MCP Top 10 entry, OWASP LLM Top 10 entry, NIST AI
RMF function and CIS control, plus the MITRE ATT&CK and ATLAS techniques a
check cites. It is a view over `scan` and `atlas` — it adds no check and
changes no grade.

```console
$ mcpscan compliance --framework owasp_mcp_top10
IANUA-Broker — compliance scorecard
  Not a compliance attestation. Each row reports what mcpscan's own checks found for a framework item; no findings is not proof of compliance.
  Inspections run: default scan
  Not run:         --online; --inspect-token-stores; --inspect-process-env; …

▶ OWASP MCP Top 10 (all 10 items) — 2 with findings · 2 partly run · 4 not assessed · 2 no check
  [FINDINGS    ] MCP01 Token Mismanagement & Secret Exposure — 1 finding(s), worst CRITICAL: CRED-PLAINTEXT (4 of 8 checks ran)
  [PARTLY RUN  ] MCP02 Privilege Escalation via Scope Creep — 4 of 9 checks ran; not run: --inspect-broker; --inspect-skill-content; --tools-json NAME=PATH or --spawn-stdio
  [NOT ASSESSED] MCP08 Lack of Audit and Telemetry — 0 of 6 checks ran; not run: --inspect-broker; --inspect-telemetry
  [NO CHECK    ] MCP09 Shadow MCP Servers — mcpscan has no check for this item
  …
```

What each status means:

| Status | Meaning |
|---|---|
| `FINDINGS` | A check mapped to the item ran and reported at least one finding |
| `NO FINDINGS` | Every check mapped to the item ran and none reported anything |
| `PARTLY RUN` | Some mapped checks ran and reported nothing; the rest need an inspection that was not enabled |
| `NOT ASSESSED` | No mapped check ran; the row names the flags that would run them |
| `NO CHECK` | mcpscan has no check for the item |

Read it with these limits in mind:

- **It is not a compliance attestation.** Each check covers a narrow, documented
  shape of a framework item. `NO FINDINGS` means those checks reported nothing;
  it does not mean the item is satisfied. Most CIS controls and half the OWASP
  LLM Top 10 have no check at all, and the scorecard shows them as `NO CHECK`
  rather than leaving them out.
- **A default scan runs a minority of the checks.** Most rows are `PARTLY RUN`
  or `NOT ASSESSED` until you add the opt-in `--inspect-*` flags, which
  `compliance` accepts and discloses exactly as `scan` does.
- **"Ran" means the inspection was enabled**, not that it found anything to look
  at. A host with no MCP configuration shows `NO FINDINGS` for the
  configuration checks.
- **An accepted finding still counts.** A row with findings stays `FINDINGS`
  when they carry an acceptance from `.mcpscan-accept.json`; the row shows how
  many are accepted. The exit code follows `--fail-on` with the same gate as
  `scan`.
- **MITRE ATT&CK and ATLAS have no fixed list**, so only cited techniques are
  listed and there is no coverage figure for them.
- **`LAN-EXPOSED` is never run here**; it belongs to `mcpscan lan`.

`--framework NAME` (repeatable) narrows the output, and `--json PATH` writes the
scorecard as JSON (`schema_version` `1.0`). The complete item lists and their
sources are in
[`src/mcpscan/compliance/catalog.py`](https://github.com/IRsoctierDT/IANUA-Broker/blob/main/src/mcpscan/compliance/catalog.py);
which flag enables each check is in
[`src/mcpscan/compliance/model.py`](https://github.com/IRsoctierDT/IANUA-Broker/blob/main/src/mcpscan/compliance/model.py).

### GitHub code scanning (SARIF)

`--sarif` writes a SARIF 2.1.0 log that GitHub ingests as code-scanning alerts on
the **Security** tab, with per-finding severity (`security-severity`) and stable
fingerprints so alerts track across commits. Paths inside the scanned repo are
emitted repo-relative so alerts annotate the offending line; secrets are never
present (only the redacted fingerprint). SARIF covers **config-file** findings;
running-socket exposure (no source file) stays in the terminal/JSON/HTML views.
Drop this into a workflow:

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v7
  - uses: actions/setup-python@v5
    with: { python-version: "3.11" }
  - run: pip install ianua-broker
  - run: mcpscan scan --sarif results.sarif --fail-on critical
    continue-on-error: true
  - uses: github/codeql-action/upload-sarif@v4
    with: { sarif_file: results.sarif }
```

This repo dogfoods it in [`.github/workflows/mcpscan.yml`](https://github.com/IRsoctierDT/IANUA-Broker/blob/main/.github/workflows/mcpscan.yml).

### Authorized network assessment (`mcpscan lan`)

`mcpscan scan` is localhost-only. `mcpscan lan` is a **separate, gated** command
for assessing MCP exposure on hosts **you are authorized to test** — and it is
**inert without a signed authorization manifest**. Governing principle:
*discovery never converts into authority.* It is exposure-only (never reads a
remote config), private-address by default, and bounded by immutable budgets.

```bash
mcpscan lan --manifest auth.toml \
            --signature auth.toml.sig \
            --allowed-signers allowed_signers \
            --invoker human \
            --dry-run            # verify + print the plan; send no packets
```

The manifest is a signed TOML file naming exact targets, ports, operator, and
expiry:

```toml
authorization_id = "ENG-2026-0710"
operator         = "you@example.com"
expires_at       = "2026-07-10T23:59:59Z"
targets          = ["198.51.100.20/32"]   # exact hosts / /32 (a human may use a capped CIDR)
ports            = [3000, 8000]
```

Sign it with your SSH key (`ssh-keygen -Y sign -n mcpscan-lan -f key auth.toml`).
`--invoker agent` gets tighter budgets and exact-hosts-only. Public targets are
refused unless named in an `--enterprise-policy` file. `--json` and `--sarif`
both work: because a LAN finding's location is a network endpoint (not a source
file), `--sarif` emits it as a SARIF **logical location**
(`kind: resource`, `fullyQualifiedName: lan://host:port`) — standards-valid for
generic SARIF and SIEM/audit consumers, **not** GitHub code scanning (which
needs a checkout file to raise an alert). No synthetic file path is ever
invented; see [ADR-16](https://github.com/IRsoctierDT/IANUA-Broker/blob/main/docs/DECISIONS.md). Step-by-step:
[`docs/LAN_OPERATOR_GUIDE.md`](https://github.com/IRsoctierDT/IANUA-Broker/blob/main/docs/LAN_OPERATOR_GUIDE.md); full design and threat
model: [`docs/proposals/LAN_SCANNING.md`](https://github.com/IRsoctierDT/IANUA-Broker/blob/main/docs/proposals/LAN_SCANNING.md).

## Documentation

| Doc | What it is |
|---|---|
| [docs/SPEC.md](https://github.com/IRsoctierDT/IANUA-Broker/blob/main/docs/SPEC.md) | Full product & technical specification (testable requirements, scoring rubric, threat model, DoD). |
| [docs/DECISIONS.md](https://github.com/IRsoctierDT/IANUA-Broker/blob/main/docs/DECISIONS.md) | Architecture decision records (ADRs). |
| [docs/ARCHITECTURE.md](https://github.com/IRsoctierDT/IANUA-Broker/blob/main/docs/ARCHITECTURE.md) | Component model, dependency direction, trust boundaries. |
| [docs/BACKLOG.md](https://github.com/IRsoctierDT/IANUA-Broker/blob/main/docs/BACKLOG.md) | Sprint-tagged tickets + requirement→ticket traceability. |
| [docs/SECURITY_SIGNOFF.md](https://github.com/IRsoctierDT/IANUA-Broker/blob/main/docs/SECURITY_SIGNOFF.md) | Threat-model verification matrix (security sign-off). |
| [docs/ADVERSARIAL_TESTS.md](https://github.com/IRsoctierDT/IANUA-Broker/blob/main/docs/ADVERSARIAL_TESTS.md) | Adversarial test battery — the tool under attack, and what it found. |
| [docs/agents/](https://github.com/IRsoctierDT/IANUA-Broker/blob/main/docs/agents/README.md) | MCP Sentinel agent suite — governed agent roles, registry, and operating model. |
| [SECURITY.md](https://github.com/IRsoctierDT/IANUA-Broker/blob/main/SECURITY.md) · [CONTRIBUTING.md](https://github.com/IRsoctierDT/IANUA-Broker/blob/main/CONTRIBUTING.md) | Reporting policy · contributor guide. |

## Status & roadmap

<!-- BEGIN GENERATED: release -->
**Current release: v1.14.0** ([changelog](https://github.com/IRsoctierDT/IANUA-Broker/blob/main/CHANGELOG.md), [PyPI](https://pypi.org/project/ianua-broker/)). <!-- x-release-please-version -->
<!-- END GENERATED: release -->

**Released on [PyPI](https://pypi.org/project/ianua-broker/)** as `ianua-broker`
(the `mcpscan` command), behind a CI gate
(ruff, mypy --strict, bandit, pytest with a 90% branch-coverage floor, on
macOS/Linux/Windows × Python 3.11–3.13), with SBOM + checksums on every release.
It ships **seven** host adapters (Claude, Cursor, Windsurf, Cline, VS Code, Zed,
Continue), SARIF 2.1.0 + a GitHub code-scanning workflow, opt-in `--fix`,
`mcpscan lan` (authorized, signed-manifest network assessment), and a
[dogfood harness](https://github.com/IRsoctierDT/IANUA-Broker/blob/main/tools/dogfood/README.md) that gates every check against a
clean+messy corpus across all hosts (0 false positives / 0 false negatives, run
in CI).

Because a scanner's own inputs are attacker-authored — a `.mcp.json` inside a
repository you just cloned is written by whoever wrote the repository — an
[adversarial test battery](https://github.com/IRsoctierDT/IANUA-Broker/blob/main/docs/ADVERSARIAL_TESTS.md) runs the tool as the
*target*: hostile configs, planted FIFOs and symlink loops, terminal-escape and
markup injection, evasion attempts, and resource exhaustion, all asserted
against four invariants (no crash, no silence, no forged report, no leak or
egress).

The CLI surface, JSON report schema, and check ids are covered by semver:
breaking changes to any of them mean a major version bump.

Since 1.0, three hardening waves have landed on top of the platform tiers in
[docs/proposals/VISION.md](https://github.com/IRsoctierDT/IANUA-Broker/blob/main/docs/proposals/VISION.md) (`inventory`, `atlas`,
`trust`, and `baseline`/`diff` drift): **continuous-validation** foundations
(validation-age staleness, a named-human risk-acceptance ledger, drift-cause
tags, reused-credential detection); **detection reach & quiet-read surfaces**
(the `--emit` alert layer, `mcpscan schedule`, token-store and running-process
credential inspection, and an autonomous-exfiltration trust composite); and
**hardening & extensibility** (reachability tiering, `--online` dependency-vuln
lookups, tool-integrity heuristics, agent-host telemetry checks, `mcpscan
selftest`, and a signed detection **data-pack** refresh channel). **`graph`
(Tier 3 — the cross-server AI attack-path graph) has now landed**, completing
the platform tiers.

**1.7–1.8 — live tool manifests.** `--inspect-live-tools` reads what a running
MCP server actually tells the model (loopback HTTP, and stdio servers inside a
digest-pinned, network-less container sandbox per ADR-18), with `LIVE-TOOL-*`
poisoning and shadowing checks; `baseline`/`diff` pin every tool individually
with named-human, digest-scoped acceptances; and `--import-mcp-lock` brings
existing mcpseal pins across. **1.11:** `--tools-json` checks and pins saved
manifests offline, and `diff --sarif` turns drift into code-scanning alerts with
before/after detail. See [docs/ROADMAP.md](https://github.com/IRsoctierDT/IANUA-Broker/blob/main/docs/ROADMAP.md) for what is next.

## License

[Apache-2.0](https://github.com/IRsoctierDT/IANUA-Broker/blob/main/LICENSE).
