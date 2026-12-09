# Design references

Static design artifacts that the report is built towards. A panel appearing in a
design does not mean it is implemented: the table below is the record of what
is.

| File | What it is |
|---|---|
| [`IANUA-BrokerUIDesign.pdf`](./IANUA-BrokerUIDesign.pdf) | Two-page export (2026-07-27) of the console mockup: the target layout for the HTML report. |

Every value in the mockup is invented sample data: the server names, the host
name, the masked key fingerprint and the timings. No real scan output,
credential or host is depicted.

## How the mockup is applied

The mockup is drawn as an interactive console. The report is not one, and stays
that way: ADR-2 and ADR-8 in [`DECISIONS.md`](../DECISIONS.md) fix the interface
as a CLI plus a single self-contained HTML file, with no server and no port.
So the mockup is the reference for **layout and content**, and three things in
it are deliberately not carried over:

- **Buttons that act** ("Re-scan", "Apply with --fix", "Open config"). A report
  is an artifact that gets forwarded; it must not run anything. Those stay CLI
  flags.
- **Web fonts and scripts.** The report inlines its CSS, ships no JavaScript and
  references nothing remote (NFR-SEC1), so it uses the system monospace stack
  rather than the mockup's typeface.
- **Anything remembered between scans** (trend lines, "first seen 18m ago",
  "last scan"). One scan produces one report; history belongs to `drift`.

## Panel status

| Mockup panel | Source in the scanner | State in `--html` |
|---|---|---|
| Header: brand, offline / zero-egress badge, read-only | `Report.generated_with_online` | Implemented |
| Posture tiles: overall, open findings, one per dimension, with point deductions | `Report`, `Severity.weight` | Implemented |
| Findings strip | `Server.findings` | Implemented, as static cards |
| Finding detail: why it matters, secret fingerprint, remediation, acceptance | `Finding` | Implemented |
| Affected server: declared / running, bind address | `Server` | Implemented, as chips on each server |
| Per-server matrix | `Server.findings` by `Dimension` | Implemented as "Servers by dimension". This is finding counts, **not** the mockup's trust factors |
| Trust per agent: secret, privilege, auto-approve, provenance, score, risk relationships | `mcpscan.trust` | Not in `--html` yet |
| Framework citations per finding | `mcpscan.atlas` | Implemented: each finding lists the atlas's citations, or says it has none |
| Drift vs baseline | `mcpscan.drift` | Not in `--html` yet |
| AI asset inventory | `mcpscan.inventory` | Not in `--html` yet |
| Host adapters audited | `mcpscan.adapters` | Not in `--html` yet |
| Scanner performance: per-check timings, hit rates, FP/FN | Not measured by the scanner | Not possible without new instrumentation |
| Sparkline trends, first-seen ages | Not kept | Out of scope for a single-scan report |
| Re-scan, Apply with `--fix`, Open config | CLI flags | Out of scope for the report, by decision |

When a row moves to "Implemented", update it here in the same change.
