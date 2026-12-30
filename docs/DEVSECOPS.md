# DevSecOps: Git Workflow, CI/CD & Supply-Chain Architecture

This document is the source of truth for how code moves from a developer's
machine to a published release, and how we keep that path secure, reproducible,
and auditable.

> **Right-sizing note.** This repository is today a single, pre-1.0, Python CLI
> published to PyPI. The model below is **trunk-based with protected `main` and
> release tags** — what mature orgs actually run for a repo this size — and it
> documents the heavier GitFlow / multi-environment topology as the *future*
> path to switch on when a second service or environment exists. We add
> ceremony when it buys safety, not before. Every phase is additive and is
> designed to land **without disrupting ongoing development** (see
> [Phased rollout](#phased-rollout)).

---

## 1. Branching strategy

### Now (trunk-based)

| Branch | Role | Protected | Deploys to |
|---|---|---|---|
| `main` | Always releasable production history. Every commit is a release candidate. | ✅ | PyPI (on tag) |
| `feature/*` | Short-lived; one change each. Branch from `main`, PR back to `main`. | — | Preview CI only |
| `hotfix/*` | Emergency fix branched from the release tag / `main`. | — | Fast-track to a patch release |
| `release/*` | Optional: staging a release when notes/version need prep before tagging. | — | TestPyPI (staging) |

Feature branches are **short-lived** (hours–days), rebased on `main`, and merged
via **squash** so `main` stays linear and each commit maps to one reviewed PR.

```mermaid
flowchart LR
    F["feature/*"] -->|"PR + green CI + review"| M["main (protected)"]
    H["hotfix/*"] -->|"fast-track PR"| M
    M -->|"tag vX.Y.Z"| R(["GitHub Release"])
    R --> P[["PyPI (prod)"]]
    R -. optional dry-run .-> T[["TestPyPI (staging)"]]
```

### Future (multi-environment GitFlow)

When a deployed service/API and a real staging environment exist, promote to the
full model **without rewriting history**: introduce long-lived `develop` and
`staging` off `main`, and map environments as below. Until then these are
documented, not created — empty long-lived branches only rot.

```mermaid
flowchart LR
    feat["feature/*"] --> dev["develop"]
    dev -->|"integration green"| stg["staging"]
    stg -->|"UAT / manual approval"| main["main"]
    hot["hotfix/*"] --> main
    dev --> D[["Dev env"]]
    stg --> S[["Staging env"]]
    main --> Pr[["Production"]]
```

---

## 2. Conventional Commits

All commits and PR titles follow [Conventional Commits](https://www.conventionalcommits.org/).
This drives changelog generation and semantic version bumps.

```
<type>(<optional scope>): <description>
```

**Types:** `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `build`,
`ci`, `security`, `chore`, `revert`.

| Commit | Version effect |
|---|---|
| `fix:`, `perf:`, `security:` (patch-class) | **patch** (0.0.x) |
| `feat:` | **minor** (0.x.0) |
| `feat!:` / `fix!:` or a `BREAKING CHANGE:` footer | **major** (x.0.0) |
| `docs:`, `test:`, `chore:`, `ci:`, `build:`, `style:`, `refactor:` | no release |

Examples:
```
feat(checks): add TLS-misconfig detection for MCP over HTTPS
fix(engine): skip unreadable config instead of raising
security(redaction): widen secret pattern for GitHub fine-grained PATs
feat(api)!: rename Report.grade to Report.overall_grade
```

Enforced on PR titles by `.github/workflows/pr-title.yml`. A commit-message
template lives in `.gitmessage` (`git config commit.template .gitmessage`).

---

## 3. Semantic Versioning

We follow [SemVer 2.0.0](https://semver.org/): `MAJOR.MINOR.PATCH`.

- **PATCH** — backwards-compatible bug/security fixes.
- **MINOR** — backwards-compatible new checks/adapters/flags.
- **MAJOR** — breaking changes to the CLI contract, JSON schema
  (`schema_version`), or public API.

The version is **single-sourced** from `pyproject.toml` `[project].version`;
`mcpscan.__version__` derives from the installed metadata. The release workflow
builds the commit the release tag points at, not whichever commit happened to
trigger the run, and refuses to publish unless that tree's version matches the tag
(`ianua-broker-vX.Y.Z`) and the tag sits on `main`.

**Automated (Phase 3 — implemented, `.github/workflows/release-please.yml`):**
[release-please](https://github.com/googleapis/release-please) reads Conventional
Commits since the last tag and maintains a *release PR* that bumps the version in
`pyproject.toml` and updates `CHANGELOG.md`. Merging that PR tags `main`, creates
the GitHub Release, and the workflow's `publish` job builds + Trusted-Publishes
to PyPI (gated on the `pypi` environment). Every release stays a reviewed,
approved PR — automation without losing the human gate. This is the **sole
publish path**: the early manual `release.yml` workflow (used for v0.1.0) has
been removed, since releases created by release-please's default token cannot
trigger an `on: release` workflow anyway.

---

## 4. Pull-request gates

A PR may merge only when **all** required checks pass. Nothing below is a manual
step — CI enforces it.

```mermaid
flowchart TD
    PR["Pull request"] --> L["ruff check (lint)"]
    PR --> Fmt["ruff format --check"]
    PR --> Ty["mypy --strict"]
    PR --> Sa["bandit (SAST)"]
    PR --> U["pytest + coverage ≥ 90%"]
    PR --> Dep["dependency-review"]
    PR --> CQ["CodeQL"]
    PR --> Ttl["PR-title (Conventional Commits)"]
    PR --> Sec["secret scanning (GitHub)"]
    L & Fmt & Ty & Sa & U & Dep & CQ & Ttl & Sec --> G{"all green?"}
    G -- yes --> Rev["≥1 approving review + conversations resolved"]
    G -- no --> Block["merge blocked"]
    Rev --> Merge["squash-merge to main"]
```

> `ruff format` is Black-compatible, so a separate Black step is redundant —
> one formatter, one source of truth. `ruff check` + `bandit` cover lint + SAST;
> `mypy --strict` covers types.

---

## 5. Branch protection (admin — set in GitHub UI/API)

Apply to `main` (and `staging` once it exists). These require repo-admin rights
and **cannot be set through the tooling in this repo** — see the
[operator checklist](#operator-checklist-things-only-a-repo-admin-can-do).

- ✅ Require a pull request before merging; **≥ 1** approving review.
- ✅ Dismiss stale approvals on new commits.
- ✅ Require **status checks to pass**: `test (*)` matrix, `security`, `CodeQL`,
  `dependency-review`, `pr-title`.
- ✅ Require branches to be **up to date** before merging.
- ✅ Require **conversation resolution**.
- ✅ Require **linear history** (enforces squash/rebase).
- ✅ **Block force pushes** and **deletions**.
- ✅ Include administrators.
- ◻️ Require **signed commits** (recommended once contributors set up GPG/SSH signing).
- Repo-wide: enable **Secret scanning** + **push protection**, **Dependabot
  alerts + security updates**, and **CodeQL default/advanced setup**.

---

## 6. CI/CD architecture

```mermaid
flowchart TD
    subgraph CI["CI — every PR & push"]
        A[checkout] --> B[setup-python + pip cache]
        B --> C[install -e .dev]
        C --> D[ruff check / format]
        D --> E[mypy --strict]
        E --> F[bandit SAST]
        F --> G[pytest + coverage gate]
        G --> H[build verification]
    end
    subgraph SEC["Security — PR, push, schedule"]
        S1[CodeQL] --- S2[dependency-review]
        S2 --- S3[pip-audit SCA]
        S3 --- S4[secret scanning]
        S4 --- S5["gitleaks (full history)"]
    end
    subgraph REL["Release — on tag / GitHub Release"]
        R1[verify tag == version] --> R2[build sdist+wheel]
        R2 --> R3[Trusted Publishing → PyPI]
        R2 --> R4[SBOM + checksums → release assets]
    end
    CI --> SEC --> REL
```

**Release sequence (supply chain):**

```mermaid
sequenceDiagram
    actor Dev as Maintainer
    participant GH as GitHub
    participant CI as Actions
    participant PyPI as PyPI (OIDC)
    Dev->>GH: merge the release-please release PR
    GH->>CI: trigger release-please.yml (push → main)
    CI->>GH: tag + create GitHub Release
    CI->>CI: build sdist + wheel (reproducible)
    CI->>CI: generate SBOM (CycloneDX) + SHA-256 checksums
    CI->>PyPI: publish via Trusted Publishing (no stored token)
    CI->>GH: attach SBOM + checksums to Release
    Note over CI,PyPI: pypi environment can require manual approval
    PyPI-->>Dev: package live
```

---

## 7. Release assets & supply-chain integrity

Every production release produces:

- **sdist + wheel** — built once, published to PyPI via **Trusted Publishing
  (OIDC)** — no long-lived API token is ever stored.
- **SBOM** — CycloneDX JSON (`sbom.cdx.json`) attached to the GitHub Release. It
  describes what a user installs — the released wheel and its runtime
  dependencies, with the package as its subject — not the CI job that built it.
- **Checksums** — `SHA256SUMS` over the distribution files.
- **Release notes + `CHANGELOG.md`** — from Conventional Commits.
- **Provenance** *(Phase 4)* — build provenance attestation
  (`actions/attest-build-provenance`) for artifacts.

Reproducibility: builds pin `hatchling`, run in an isolated environment
(`python -m build`), and the version-vs-tag guard prevents drift.

**CI action pinning.** Every third-party action in `.github/workflows/` is pinned
to a full 40-character commit SHA with a release comment, e.g.
`actions/checkout@<sha> # v7.0.1`. A tag or branch (`@v7`, `@release/v1`) is a
mutable pointer that whoever controls the upstream repository can move, and the
next run would execute that code with this repository's token, secrets and PyPI
publishing identity; a commit SHA cannot be moved. Dependabot
(`github-actions` ecosystem) bumps the SHA and the comment together, so every
upstream change arrives as a reviewable PR. `tests/test_workflow_pinning.py` fails
CI if a workflow references an action by tag or branch, or omits the release
comment. Resolve a new pin to the **commit** — for an annotated tag that is the
peeled `^{}` line of `git ls-remote --tags`, not the tag object:

```bash
git ls-remote --tags https://github.com/actions/checkout.git 'refs/tags/v7.0.1*'
```

---

## 8. Environments, deployment & rollback

For a PyPI-distributed CLI, "environments" map to package indexes:

| Stage | Index | Trigger | Gate |
|---|---|---|---|
| Staging | **TestPyPI** | `release/*` or pre-release tag `vX.Y.Z-rc.N` | automatic |
| Production | **PyPI** | published GitHub Release on `main` | **manual approval** on the `pypi` environment |

```mermaid
flowchart LR
    feat["feature/*"] --> ci["CI gates"] --> main["main"]
    main --> rc["pre-release rc → TestPyPI"]
    rc --> approve{"manual approval"}
    approve -->|approved| prod[["PyPI (prod)"]]
    approve -->|rejected| stop["hold"]
```

### Rollback

PyPI versions are **immutable** — you cannot overwrite or re-upload `X.Y.Z`.
Rollback = **roll forward** to a fixed patch:

1. **Yank** the bad release on PyPI (`pip` won't newly select a yanked version,
   but existing pins still resolve). This is the fast mitigation.
2. Branch `hotfix/x.y.(z+1)` from the last-good tag, apply the fix, PR to `main`.
3. Tag `vX.Y.(Z+1)` → publish. Announce in `CHANGELOG.md` and the GitHub Release.
4. If a secret leaked in a build, **rotate it** and treat per `SECURITY.md`.

For a future deployed service, rollback = redeploy the previous immutable image
tag / revert the release, gated by the same manual-approval environment.

### Disaster recovery

- **Source** — GitHub is the system of record; every maintainer keeps a full
  clone (git is distributed). Tags + Releases are reproducible from source.
- **Publish identity** — Trusted Publishing means there's no token to lose; if
  the PyPI project is compromised, rotate the Trusted Publisher config and 2FA.
- **CI/CD** — workflows are version-controlled; a green `main` can always
  rebuild and republish from a tag.
- **Secrets** — none are stored in the repo (OIDC); `.env`/config never
  committed (enforced by this very tool + secret scanning).
- **Audit trail** — protected history, required PRs, signed commits (optional),
  and immutable Releases give a complete, tamper-evident record.

---

## 9. Repository structure

Current layout (extended as the platform grows):

```
.
├── .github/
│   ├── workflows/         # ci, release, codeql, dependency-review, pr-title, sbom
│   ├── ISSUE_TEMPLATE/    # bug_report, feature_request, config
│   ├── PULL_REQUEST_TEMPLATE.md
│   └── dependabot.yml
├── src/mcpscan/           # package (pure core + I/O edges)
├── tests/                 # pytest suite (+ conftest fixtures)
│   └── adversarial/       # the tool-as-target battery (docs/ADVERSARIAL_TESTS.md)
├── docs/                  # SPEC, ARCHITECTURE, DECISIONS, this file, site
├── CHANGELOG.md  README.md  LICENSE  NOTICE
├── CONTRIBUTING.md  CODE_OF_CONDUCT.md  SECURITY.md
├── CODEOWNERS
└── pyproject.toml
```

Future top-level dirs, added only when first needed (documented so growth is
predictable, not speculative): `services/`, `packages/`, `docker/`, `infra/`
(IaC), `scripts/`, `examples/`.

---

## 10. Automation inventory

| Workflow | Trigger | Purpose |
|---|---|---|
| `ci.yml` | PR, push | lint, format, types, SAST, tests+coverage, build (3 OS × 3 Py) |
| `codeql.yml` | PR, push → main, weekly, manual | CodeQL advanced setup: semantic security analysis (python + actions), `security-extended` suite, least-privilege token; public repos only |
| `mcpscan.yml` | PR, push → main | dogfood: mcpscan scans its own checkout and uploads SARIF to code scanning; public repos only |
| `dependency-review.yml` | PR | block PRs that add vulnerable/incompatible deps |
| `pr-title.yml` | PR | enforce Conventional Commit PR titles |
| `release-please.yml` | push → main | maintain release PR (version + changelog), tag, publish to PyPI via Trusted Publishing, and attach the CycloneDX SBOM + SHA-256 checksums — the sole release path |
| `pages.yml` | CI success on main, manual | publish `docs/` to GitHub Pages (SHA-pinned Node 24 actions) after owner approval on the `github-pages` environment; replaces the built-in branch deploy |
| `dependabot.yml` | schedule | pip + github-actions update PRs, weekly; every `github/codeql-action` sub-action is bumped in one grouped PR |

> **Code scanning (CodeQL, SARIF upload) & dependency review are GitHub Advanced
> Security features** — free on **public** repos, unavailable on a private
> personal repo, where every run fails ("Code scanning is not enabled for this
> repository").
> - **CodeQL** runs from the committed **advanced setup**, `codeql.yml`. GitHub's
>   CodeQL **default setup** must stay **off** (Settings → Code security): default
>   + advanced conflict, and the advanced run fails with a configuration error
>   (the three failures before 2026-10-23 recorded under T-601 in `STATUS.md`).
>   The symptom is specific: analysis succeeds, then the upload is rejected with
>   "CodeQL analyses from advanced configurations cannot be processed when the
>   default setup is enabled". It recurred on 2026-12-28/29 (one PR run and the
>   weekly scan), so check this setting first whenever both languages go red at
>   the `Perform CodeQL Analysis` step.
> - **CodeQL's token is scoped down.** `codeql.yml` grants nothing at workflow
>   level and only `security-events: write` + `contents: read` on the job, checks
>   out without persisting credentials, bounds the job with `timeout-minutes`,
>   and runs the `security-extended` suite. `tests/test_ci_guards.py` fails a
>   change that widens any of these.
> - **Every job that needs Advanced Security** — CodeQL's `analyze`, the
>   `mcpscan.yml` SARIF upload, and `dependency-review.yml` — carries
>   `if: github.event.repository.visibility == 'public'`, so it skips (neutral)
>   while private and self-activates when the repo is public.
>   `tests/test_ci_guards.py` fails any such job that lacks the guard.
> - **One CodeQL release.** Every `github/codeql-action` step (`init`, `analyze`,
>   `upload-sarif`) must be pinned to the same release, or CodeQL fails the run
>   on a version mismatch. Dependabot groups them so they move in one PR, and
>   `tests/test_ci_guards.py` fails a change that splits them.
>
> On a private repo, SAST/SCA are still covered by `bandit` + `pip-audit` in the
> security job. Going private also moves Actions onto **metered minutes**: the
> 3 OS × 3 Python matrix runs macOS and Windows cells, billed at a premium, on
> every PR and every merge, so check the spending limit before switching.

---

## Phased rollout

Each phase is a reviewed PR; nothing becomes *blocking* until the operator flips
branch protection (Phase 2). Ongoing development is never interrupted.

- **Phase 1 — Foundation (this PR, additive):** `CODE_OF_CONDUCT.md`,
  `CODEOWNERS`, `dependabot.yml`, `codeql.yml`, `dependency-review.yml`,
  `pr-title.yml`, commit template, this document. All run green
  alongside current CI; none block yet.
- **Phase 2 — Enforcement (operator):** enable secret scanning + push
  protection, Dependabot alerts, and branch protection on `main` (Section 5).
  This is the point the gates become required.
- **Phase 3 — Release automation (implemented):** `release-please` maintains a
  release PR (version bump + changelog + tag) from Conventional Commits, then
  auto-publishes to PyPI via Trusted Publishing. Operator step: add a second PyPI
  Trusted Publisher for `release-please.yml`.
- **Phase 4 — Provenance & staging:** add build-provenance attestations and a
  TestPyPI pre-release path (`vX.Y.Z-rc.N`).
- **Phase 5 — Multi-service (when justified):** introduce `develop`/`staging`
  branches + environments, `docker/`, and `infra/` only when a deployed service
  exists.

## Operator checklist (things only a repo admin can do)

These are GitHub **settings**, not files, so they can't be committed — do them in
the UI once:

- [ ] Settings → Code security: enable **Secret scanning** + **Push protection**.
- [ ] Settings → Code security: enable **Dependabot alerts** + **security updates**.
- [ ] Settings → Code security: leave **CodeQL default setup off** — CodeQL runs
      from the committed advanced `codeql.yml`, and the two conflict.
- [ ] Keep the repository **public**: code scanning, SARIF upload and dependency
      review are unavailable on a private personal repo, and Actions minutes
      become metered (see the note under §10).
- [ ] Settings → Actions → General → Workflow permissions: enable **"Allow
      GitHub Actions to create and approve pull requests"**. **Required for
      release-please** to open its release PR — without it the workflow fails with
      *"GitHub Actions is not permitted to create or approve pull requests."*
- [ ] Settings → Actions → General → Actions permissions: enable **"Require
      actions to be pinned to a full-length commit SHA"**, so GitHub itself refuses
      an unpinned action — server-side enforcement behind the CI guard in Section 7.
- [ ] Settings → Branches → add a **ruleset/branch protection** for `main` per Section 5.
- [ ] Settings → Environments → create **`pypi`** with a **required reviewer** (you).
- [ ] PyPI → add a **Trusted Publisher** on the **`ianua-broker`** project for
      workflow **`release-please.yml`** + environment **`pypi`**, so the release
      path can publish.
- [ ] (Optional) enforce **signed commits** once signing keys are set up.
