# secure-cicd-kit

**Employer-neutral, reusable CI/CD + security library for GitHub Actions.** Clean-room rebuild of the reusable-workflow
pattern: enforced security gates, supply-chain integrity (SBOM + container/dep scanning), OIDC-only cloud auth, and
deploy-by-digest — all as `workflow_call` reusables and composite actions that any repository references instead of
copy-pasting inline pipeline logic.

```
Provenance & IP: this is a CLEAN-ROOM reconstruction of the reusable-CI PATTERN (studied, then rebuilt fresh) —
employer-neutral reserved IP. It contains NO organization names, registry hosts, resource groups, tenant/subscription/
client IDs, or product codenames. Every environment-specific value is a workflow INPUT or SECRET supplied by the caller.
Portable to any org (drop it into an <org>/secure-cicd-kit repo and reference it). Sibling to landing-zone-platform.
```

## Design principles (carried forward, neutralized)
- **Security gates before deploy** — SAST + secret + dependency + IaC scans run as required checks; deploys can't proceed without them.
- **Supply-chain integrity** — SBOM (Syft, SPDX JSON), container scan (Trivy), image-digest pinning, provenance metadata.
- **OIDC-only** — no long-lived cloud credentials; federated identity only.
- **No deploy-on-push** — deploys are dispatch/gated, never automatic on push.
- **Dual-partition parity** — the same pipeline shape works for commercial and sovereign/government clouds via inputs (no hardcoded endpoints).
- **Caller supplies identity** — org, registry, resource group, tenant/subscription/client all arrive as inputs/secrets.

## From zero to a gated repository

The current path for a repository adopting the kit. Each step names the page that holds the detail.

1. **Host your own copy of the kit, and pin it by commit SHA.** Fork or import this repository into your
   organisation, and let other repositories call it (Settings > Actions > General > Access;
   [SETUP.md section 1.5](docs/adoption/SETUP.md#15--let-other-repositories-consume-the-kit)). Every caller
   names a **40-character commit SHA** of a commit published on that repository, never `@main` or a tag: the
   verdict is only as trustworthy as the code that produced it. Check a SHA is published with
   `git branch -r --contains <sha>`.
2. **Wire the repository with `kit init`** (recommended). It detects the stack, writes the callers pinned to
   your SHA, and opens one pull request whose description is the checklist of what only a person can do.
   Use the button (`templates/kit-init.yml`) or the command line (`scripts/kit_init.py`):
   [GETTING_STARTED_1_HOUR.md](docs/adoption/GETTING_STARTED_1_HOUR.md). Organisation-wide setup first:
   [START_HERE_KIT.md](START_HERE_KIT.md). By hand instead: start from `templates/security.yml` and
   `templates/policy.yml`.
3. **Call the reusable workflow.** The smallest caller:
   ```yaml
   permissions:            # the caller must grant everything the kit's jobs request, or GitHub
     contents: read        # refuses the whole run before any job starts (startup_failure)
     security-events: write
     actions: read         # the CodeQL job
     pull-requests: read
   jobs:
     security:
       uses: YOUR_ORG/secure-cicd-kit/.github/workflows/reusable-security.yml@<40-hex commit sha>
       with:
         environment: prod      # the baseline-ledger environment this run is for (empty = none named)
         node_version: '24'     # Node projects: match your .nvmrc / engines
     policy:
       uses: YOUR_ORG/secure-cicd-kit/.github/workflows/workflow-policy-check.yml@<40-hex commit sha>
   ```
   The defaults are the baseline: `language: auto` scans every ecosystem discovery finds, and
   `iac_mode: auto` scans any Terraform, Bicep, ARM, Kubernetes, Helm or Dockerfile found. Every input:
   [USAGE.md](docs/adoption/USAGE.md). Read the verdict from the `routing_result` output, never from a
   job's colour. `enable_iac` is deprecated and ignored; use `iac_mode`.
4. **Node 24.** `node_version` defaults to `24` (Node 20 is past end of life); set it to the line in your
   `.nvmrc`, `.node-version`, `volta.node` or `engines.node`. Node 24 is measured against a seeded corpus:
   CodeQL reads it through ES2025; Semgrep cannot fully parse class static blocks and names any such file;
   ESLint names every file it cannot parse as a `VERSION_GAP`. A file a scanner cannot read is never shown
   as clean. Node 26 is not yet measured. Detail: [USAGE.md](docs/adoption/USAGE.md).
5. **Require one aggregate check.** The `Security gate` job passes `DECISION_REQUIRED` and advisories; only a
   deploy refuses them. A repository that deploys nothing therefore adds one aggregate job, `Checks
   required`, that enforces the verdict, and requires only that check:
   [CONSUMER_AGGREGATE.md](docs/adoption/CONSUMER_AGGREGATE.md).
6. **Turn on the branch-protection ruleset** for your repository type, with the exact check names the kit
   emits, after the first run is green (a required check that has never passed blocks every pull request):
   [BRANCH_PROTECTION_SETTINGS.md](docs/adoption/BRANCH_PROTECTION_SETTINGS.md), section 3 for an
   application repository. Which profile fits your team (solo, small team, critical service):
   [developer-safety/branch-protection/PROFILES.md](developer-safety/branch-protection/PROFILES.md). How the
   kit's own merge gate tells a personal repository from an organisation's:
   [GOVERNANCE_PROFILES.md](docs/operations/GOVERNANCE_PROFILES.md).
7. **Start at crawl, move up deliberately.** A new repository starts at crawl: everything runs and reports,
   and only committed secrets, known-exploited vulnerabilities and known-malicious packages block. The
   level comes only from the policy register on the protected default branch
   ([POLICY_REGISTER.md](docs/adoption/POLICY_REGISTER.md)); rollout pacing is in
   [ROLLOUT_PLAN.md](docs/adoption/ROLLOUT_PLAN.md).

**Not deploying to Azure? You need no secrets at all**: `reusable-security.yml` runs unauthenticated.
Deploying: OIDC and environments in [SETUP.md](docs/adoption/SETUP.md) and
[GOTCHAS.md](docs/operations/GOTCHAS.md). Something failed: [docs/START-HERE.md](docs/START-HERE.md),
door 2, and every refusal in plain words in [ERRORS.md](docs/errors/ERRORS.md).

### Three rules everything else follows from

1. **Silence is never a correct outcome** — findings, an explicit "nothing to scan and here is the path I searched", or a loud failure. Never quiet success.
2. **Never change scanner configuration to make a real run green** — classify first.
3. **Detection immediately, enforcement deliberately** — start at crawl.

### No GitHub Advanced Security required

Every engine is open source. GHAS only ever supplied the Security tab, PR annotations and triage —
findings always persist as build artifacts regardless, and unavailable publication is reported as a
warning ("NOT published to the Security tab … ANALYSIS=COMPLETE") rather than a failed scan.

## Status
| Surface | State |
|---|---|
| `reusable-security.yml` (scan → report → gate → `routing_result`) | **Proven end to end on GitHub** from a consumer-style caller: 20/20 seeded signals detected by the right scanner, negative control clean, caller blocked — on `main` itself (`ef4b15d`, run 38934329462; negative 38934348351 failed as designed). CodeQL proven on a separate consumer repository (runs 38817782084, 38820564939) |
| `reusable-build-docker.yml` | **Proven live**: build once, Trivy gate before push, SBOM, push to a cloud registry over OIDC, digest read back (`REGISTRY_IDENTITY_PROVEN`) (runs 38857011286, 38857017667, 38857024014) |
| `reusable-deploy-containerapp.yml`, `reusable-deploy-appservice.yml` | **Proven live** on a sandbox subscription: verdict refusal before login, healthy deploy of a kit-built digest, verified rollback, a second actor's change refused, App Service slot swap |
| `reusable-ticket-reconcile.yml` | reconciler proven live on a personal Jira; the armed workflow itself has no hosted run; Azure DevOps against stubs only |
| `reusable-nvd-cve.yml` | Trivy and Dependency-Check detection proven locally with the real tools; its NVD data comes by default from the Dependency-Check project's public datafeed, a third-party host the runner must reach (no organisation-hosted mirror unless the optional Release 4 organisation mirror is configured -- KDEC-032, built; its first live run is owed), and a sustained hosted run showing that data current is owed. `fail_on_cvss` ships at 9.0 (owner ruling O-12; above 10 never fails, and the posture record calls any value above 9.0 a softened gate) |
| attestation signing and verification | built; held — needs a public repository or Enterprise Cloud |
| SHA-pinning of the kit's own third-party actions | **pinned locally**: all 166 remote `uses:` (workflows, composites and the overlay) carry a commit SHA and its exact release; the dogfood policy check runs `require_sha_pinning: true`, `soft_fail: false`, no weakening. A hosted self-test run on the pinned tree is owed ([docs/assurance/PINNING.md](docs/assurance/PINNING.md)) |

Every row, its run or proof and its scope: [docs/assurance/RELEASE_1_EVIDENCE_MANIFEST.md](docs/assurance/RELEASE_1_EVIDENCE_MANIFEST.md).
What the kit still lacks: [docs/assurance/COMPLETION_LEDGER.md](docs/assurance/COMPLETION_LEDGER.md).
Adoption sequence in [docs/adoption/USAGE.md](docs/adoption/USAGE.md).

**Provider independence:** every control here is a deterministic asset — policy-as-code, a contract
checker, a JSON Schema, a shell resolver. All of it runs on a GitHub runner with Python and `curl`,
with no model in the loop. No essential security capability of this kit requires a particular AI
provider to execute or validate it.

## Layout
```
.github/workflows/     reusable (workflow_call): reusable-security · reusable-nvd-cve ·
                       reusable-build-docker · reusable-deploy-containerapp ·
                       reusable-deploy-appservice · reusable-propose-ledger ·
                       reusable-ticket-reconcile · workflow-policy-check · verify-azure-oidc
                       kit-internal: self-test · consumer-path-test/-negative ·
                       live-deploy-acceptance · validate-scanners · nvd-cve
.github/actions/       composites: setup-python/node/terraform, azure-login-oidc, docker-build-push,
                       render-version-metadata, determine-changes, verify-attestation, and the
                       flagship's own discover, resolve, resolve-policy, scan-report, propose-ledger
                       (called via $/)
templates/             consumer starters: security.yml · policy.yml · build-deploy.yml · nvd-cve.yml
                       · policy-registration.example.json (a repository's own policy) ·
                       policy-register.central.example.json (org/team/product policy; see
                       docs/adoption/POLICY_REGISTER.md)
profiles/              repo-class intent records + profile.schema.json (inert: nothing reads them yet)
schemas/               JSON schemas (dispositions, policy registration, expected signals, run record)
assurance-taxonomy.yaml  every state word the workflows emit
docs/                  START-HERE · adoption/ · explainer/ · architecture/ · assurance/ · operations/
scripts/               the kit's canonical scripts; pin-actions.sh (tag -> commit SHA resolver)
```

## Governance gate
`workflow-policy-check.yml` lints a consuming repo's own pipelines against the CI supply-chain threat
model — mutable action refs, ambient token authority, fork-controlled code holding secrets,
long-lived cloud credentials, deploy-on-push, tag-based deploys, and shell injection via
attacker-controlled expressions. Nine rules, rationale, and the adoption path are in
[docs/architecture/POLICY.md](docs/architecture/POLICY.md). This is the piece the source devkit documented but never promoted
out of inline pipeline logic.

## About the cited run ids
Documents and commit messages in this kit cite workflow run ids (for example "run 38817782084") as
evidence for what was observed. Those runs belong to the private repository the kit is developed
in, so they are not viewable from a public copy. They are kept as citations, not links: each one
names a specific observation that can be produced on request.

## What "better" adds vs the original
The source devkit shipped CodeQL + Semgrep + build + deploy as reusables, but left **secret-scan, code-quality, IaC-scan,
and dependency-scan as repo-local duplicates** (copied across three repos) and the **policy-check gate inline**. This kit
**promotes all of those into shared reusables** and folds the scanners into one callable `reusable-security.yml` umbrella,
so a repo gets "all the security scans" from a single `uses:` line — the thing that was missing.

## Required secrets (by phase)
| Secret | Phase | Purpose |
|---|---|---|
| `SEMGREP_APP_TOKEN` | 1 (optional) | Semgrep managed rules/dashboard |
| `NVD_API_KEY` | 1b (only if the datafeed is emptied) | `reusable-nvd-cve.yml` builds its NVD database from the Dependency-Check project's public datafeed (https://dependency-check.github.io/DependencyCheck_Builder/nvd_cache/) by default and does not use the key. The key is used only when `nvd_datafeed_url` is set to `""` (the NVD API directly). Unless the optional Release 4 organisation mirror is configured (KDEC-032, `docs/adoption/FEED_MIRRORS.md`; built; its first live run is owed), the runner needs egress to that third-party host |
| `AZURE_TENANT_ID` / `AZURE_SUBSCRIPTION_ID` / `AZURE_CLIENT_ID` | 2–3 | OIDC federated login, passed explicitly to the build and deploy reusables (identifiers, not credentials; the partition is the `cloud` input, `commercial` or `gov`) |
| `JIRA_EMAIL` + `JIRA_TOKEN`, or `AZDO_PAT` | ticketing | `reusable-ticket-reconcile.yml`, one backend per run |

## License

No license is granted for this repository yet, and all rights are reserved. Third-party tools the
workflows run are not part of this repository and keep their own licenses; see
[docs/THIRD_PARTY_TOOLS.md](docs/THIRD_PARTY_TOOLS.md).

## Security and contributing

Report a vulnerability privately as described in [SECURITY.md](SECURITY.md), never in a public issue.
Contributions are not being accepted until a license is published; see [CONTRIBUTING.md](CONTRIBUTING.md).
