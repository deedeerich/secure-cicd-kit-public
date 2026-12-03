# START HERE: the secure CI/CD kit, in this copy

This file travels inside every copy of the kit (the repository and every export of it), so a copy explains itself.
Read it top to bottom once. Every step names the exact file to read next; nothing here changes a setting.

## 1. What this is

The secure CI/CD kit is a set of **reusable GitHub Actions workflows** and the scripts they run. An application
repository calls them, pinned to one exact kit commit, and gets: the security scanners and one gate that decides
every pull request at the repository's adoption level (crawl, walk, run); build, deploy and rollback to Azure with
a human approval before uat and prod; tickets for findings; and plain-English explanations of every refusal
(`docs/errors/ERRORS.md`). Your organisation hosts **its own copy** of the kit (this one), and its repositories call
that copy.

| folder | what it holds |
|---|---|
| `.github/workflows/reusable-*.yml` | the workflows your repositories call |
| `templates/` | the starter callers (kit init writes them for you) |
| `scripts/`, `.github/actions/` | what the workflows run |
| `docs/adoption/` | the guides named below |
| `overlays/<org>/` | your organisation's own material, when this copy was exported for you |
| `tests/`, `tools/battery.py` | the kit's own proofs (they run in the kit's self-test, not in your applications) |

## 2. Bring this copy into your organisation's kit repository (once per release)

- **A new kit repository:** create an empty private repository in your organisation, put the unzipped files in it,
  commit once, and push (`EXPORT_MANIFEST.md` in an exported copy says the same).
- **An existing kit repository:** never copy the files over it by hand. Import plan-first with the import tool and
  the step-by-step page that come **beside** this zip in its package (`tools/plan_import.py`, `IMPORT_<commit>.md`):
  make a plan, review it, apply exactly the reviewed plan, stage only what it wrote, then hand-merge the protected
  files it lists. A file you edited is never overwritten, and an untracked file is never replaced.
- Then run the kit's own checks in the repository: `python tools/battery.py --fast` (UNKNOWN for a tool your
  machine lacks, never a failure), and open the import pull request: the self-test must be green, with
  `Self-test required` green. An import into `dev` needs those checks only; the approval is on the pull request from
  `dev` into `main` (section 3, item 6).

## 3. The organisation's one-time setup (an organisation owner and the platform team)

1. **Let repositories call the kit:** kit repository, Settings > Actions > General > Access: "Accessible from
   repositories in the organisation" (`docs/adoption/SETUP.md` section 1.5).
2. **Create the org overlay**, the governed settings no repository can override: copy
   `templates/kit-org-settings.example.json` to `overlays/<your org>/kit-org-settings.json`, fill every `<...>`, and
   validate it: `python3 scripts/org_settings.py validate overlays/<your org>/kit-org-settings.json`. It names the
   approver teams, the adoption level, the Azure cloud of each environment, ticket routing, and (for a team of two
   or fewer with no approver group) the small-team self-approval. Why it lives here and not in a variable:
   `docs/adoption/SETTINGS_PRECEDENCE.md`.
3. **The approver teams** (KDEC-044, proposed): two GitHub teams, for example platform approvers and security
   approvers, named in the overlay; they become the uat/prod reviewers and the CODEOWNERS of `.github/workflows/`,
   `.kit/` and `id-mappings.json` in every repository, and they are never ruleset bypass actors
   (`docs/adoption/BRANCH_PROTECTION_SETTINGS.md`).
4. **Organisation variables** that are shared, not governed (`JIRA_HOST`, `JIRA_PROJECT`, the feed mirror), at the
   level `docs/adoption/SETTINGS_PRECEDENCE.md` gives for each.
5. **The kit repository's own rulesets:** require `Self-test required` (`docs/adoption/BRANCH_PROTECTION_SETTINGS.md`
   section 1).
6. **Only `main` needs an approval** (KDEC-073). A long-lived `dev` branch requires the same status checks as `main`
   but never an approval: work merges into `dev` when its checks are green, and a person approves once, on the pull
   request from `dev` into `main`. The ruleset is `docs/adoption/BRANCH_PROTECTION_SETTINGS.md` section 3a. The uat
   and prod environments keep their own deployment approval.
7. **Record which scanners your organisation runs** (KDEC-069). What each repository must be scanned for comes from
   discovery and `scanner-obligations.json`, never from which tokens exist. For every external scanner you connect
   (Sonar, ZAP, a WordPress scanner) add an `ADOPTED` line; when a licence lapses or a tool is replaced, add a
   one-line `RETIRED` record instead of just deleting the token. A required scanner that did not run blocks
   **production** unless another qualified provider covered the same obligation or a second person approved a
   time-bound exception (owner ruling 2026-11-25). How to adopt, retire, add a provider, accept a gap and
   troubleshoot: `docs/operations/SCANNER_OBLIGATIONS.md`.

## 4. Each application repository: `kit init`

Run `kit init` once per repository: it detects the stack and the host (github.com or `<tenant>.ghe.com`), applies
your org overlay, writes the callers pinned to this kit's commit, and opens one pull request whose description is
the checklist of what only a person can do (each item: what, how, why).

```bash
python3 -m pip install PyYAML
python3 scripts/kit_init.py --target ../my-app --kit-repo <your-org>/<kit-repo> --dry-run   # look first
python3 scripts/kit_init.py --target ../my-app --kit-repo <your-org>/<kit-repo>             # one branch, one PR
```

Or the button: copy `templates/kit-init.yml` into the repository, pin it, and run **Actions > Kit init**. The guide:
`docs/adoption/GETTING_STARTED_1_HOUR.md`. Run `kit init` from a kit checkout at a **published** commit, one that
`git branch -r --contains <sha>` shows on the kit repository your repositories call. A local commit cannot be
resolved by GitHub, so every caller pinned to it fails. Add `--base dev` when the team merges into `dev` first.

**The adoption level is set by the policy register, not by `.kit/settings.json`.** The gate reads its rung (crawl,
walk, run) only from `.security/policy-registration.json` on the repository's protected default branch (and the
organisation's central register, `docs/adoption/POLICY_REGISTER.md`). `kit init --adoption-level walk` or `run`
writes that register for you, attributed to `--policy-authority` (default: the repository owner); without a register
every run is crawl.

**A repository someone wired by hand before** (copied templates, overlay pipelines): read
`docs/adoption/MIGRATE_FROM_HAND_WIRED.md` first. kit init never overwrites a file it did not write; it lists it.

## 5. The three pages to keep open

| page | when |
|---|---|
| `docs/adoption/GETTING_STARTED_1_HOUR.md` | the first hour in any repository, and the FAQ |
| `docs/adoption/SETTINGS_PRECEDENCE.md` | where each variable and secret goes, what wins, and what the kit refuses |
| `docs/adoption/MIGRATE_FROM_HAND_WIRED.md` | before kit init on a repository wired by hand |

Maintainers of the kit itself: `docs/maintainers/MAINTAINER_HANDOFF.md` (current state, release, what is held),
`docs/maintainers/EXTENDING_THE_KIT.md` and `docs/maintainers/RETIRING_FROM_THE_KIT.md` (adding and taking away), and
`docs/operations/TROUBLESHOOTING.md` (every refusal and exit code: cause, how to confirm, fix).

Also: `docs/adoption/ROLLOUT_PLAN.md` (waves, crawl lasts 4 weeks optimally, 2 months preferred, 6 months at most),
`docs/errors/ERRORS.md` (every refusal in plain words), `docs/adoption/BRANCH_PROTECTION_SETTINGS.md` (the rulesets
and the uat/prod environments).

## 6. Expected alerts on the kit's own test fixtures

The kit's tests carry deliberately vulnerable fixtures: the scanners must be proven to detect them. So your kit
repository will raise alerts on them. They are never installed, run, built into an image or deployed. Every one is
listed, with its expected finding and why it is there, in `tests/negative-test-manifest.json`. The Dependabot alerts
you should expect include:

| file | package | pinned | advisories (GHSA) | why |
|---|---|---|---|---|
| `tests/consumer-fixture/full/java/pom.xml` | `org.apache.logging.log4j:log4j-core` | 2.14.1 | GHSA-jfh8-c2jp-5v3q, GHSA-7rjr-3q55-vv33, GHSA-p6xc-xr62-6r2g, GHSA-8489-44mv-ggj8, GHSA-vc5p-v9hr-52mj, GHSA-6hg6-v5c8-fphq, GHSA-h383-gmxw-35v2, GHSA-3pxv-7cmr-fjr4 | Java dependency seed (`deps:java-cve`) |
| `tests/consumer-fixture/full/php/composer.lock` (and `composer.json`) | `phpmailer/phpmailer` | 5.2.18 | GHSA-4pc3-96mx-wwc8, GHSA-58mj-pw57-4vm2, GHSA-4x5h-cr29-fhp6, GHSA-7w4p-72j7-v7c2, GHSA-f7hx-fqxw-rvvj, GHSA-77mr-wc79-m8j3, GHSA-7q44-r25x-wm4q | PHP dependency seed (`deps:php-cve`); `tests/prove_deps_scan_composer.py` expects it at CRITICAL |
| `tests/consumer-fixture/full/node/`, `full/services/api/`, `full/python/`, `full/go/`, `full/dotnet/`, `seeded/` | lodash, minimist, axios, handlebars, requests, pyyaml, jinja2, urllib3, gopkg.in/yaml.v2, Newtonsoft.Json, System.Text.Encodings.Web | see the manifest | see the manifest | the other ecosystems' seeds |

The advisory ids came from an offline Trivy scan of 2026-11-24. The two .NET seeds record none yet, so any alert on
them reads NEW until a reviewed edit adds the ids.

**Your organisation makes its own dispositions.** Evaluate and record each alert under your own governance, one alert
at a time. Never dismiss by directory: a new advisory on a seeded package, a pin that moved, or a new dependency beside
the seeds is a real alert. To tell a known seed from a new one, save the alerts (for example
`gh api repos/<org>/<kit-repo>/dependabot/alerts --paginate > alerts.json`) and run:

```bash
python3 scripts/fixture_seeds.py classify alerts.json     # KNOWN_SEED or NEW, with the cause; exit 1 if any is NEW
python3 scripts/fixture_seeds.py check                    # the manifest still matches the tree
```

A KNOWN_SEED result says the alert was expected. It is not a disposition.
