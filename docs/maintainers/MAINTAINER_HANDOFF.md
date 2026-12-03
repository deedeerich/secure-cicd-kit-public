# Maintainer hand-off: the kit's current state, where things live, how to release, what is held

```
As of:     2026-11-25 (the kit revision of KDEC-069 to KDEC-074; dev trunk after the first hosted qualification)
Read with: .context/products/secure-cicd-kit/current-state.md (the reconciled record; private repository only), docs/explainer/10-CHANGE-LOG.md
Update:    whenever a release, a hold or the trunk changes. A stale hand-off is worse than none: date every change.
```

## 1. Current state (the three lines that matter)

| Line | Where | State |
|---|---|---|
| **Released** | the default branch, `main` | Release 4.x (commit `62cae61`, 2026-11-06). This is what consumers should pin. |
| **Release candidate** | branch `release/main-candidate-5`, its pull request into `main` | Release 5 candidate, a draft pull request on **HOLD** by the owner. Not released. |
| **Development trunk** | branch `integ/r5-fixes-2026-11-11` | the 2026-11-25 revision: scanner obligations (KDEC-069), promotion re-evaluation (KDEC-070, with the owner-approved production block for a required scanner that did not run), azurerm 5 and the Terraform job (KDEC-071), the negative-test manifest (KDEC-072), only `main` needs approval (KDEC-073), a missing tool is never PASS (KDEC-074). Decisions are PROPOSED unless their entry says OWNER-APPROVED. |

The kit has **no version string**: a copy is identified by its commit SHA, which is what callers pin
(`uses: <org>/<kit>/.github/workflows/<workflow>.yml@<40-hex>`, written by `scripts/kit_init.py`). Release names
("Release 4", "Release 5 candidate") are used in prose and in the change log only.

## 2. Where things live

| What | Where |
|---|---|
| The workflows consumers call | `.github/workflows/reusable-*.yml`; callers in `templates/` |
| The kit's own checks | `.github/workflows/self-test.yml`; the required check is `Self-test required` (`docs/adoption/BRANCH_PROTECTION_SETTINGS.md`) |
| The local twin of the self-test | `tools/battery.py` (`--fast`, `--list`, `--only`); `CONTRIBUTING.md` |
| What must be scanned and by whom | `scanner-obligations.json`, `scanner-registry.yaml`, `capability-floor.json` (all protected) |
| Every state word | `assurance-taxonomy.yaml` (`scripts/reconcile_taxonomy.py`) |
| Every refusal, in plain words | `docs/errors/errors.json` -> `docs/errors/ERRORS.md` and `docs/operations/TROUBLESHOOTING.md` (both generated) |
| Every file explained | `docs/architecture/code-walkthrough/` (`tests/check_code_walkthrough_coverage.py`) |
| Decisions, risks, current state | `.context/products/secure-cicd-kit/` (`decisions.md`: the KDEC register; private repository only, never exported) |
| Guarded-path change records | `docs/assurance/PROTECTED_CHANGE_LOG.md` (append-only; `scripts/protected_paths.py --check-change`) |
| How to add or retire anything | `docs/maintainers/EXTENDING_THE_KIT.md`, `docs/maintainers/RETIRING_FROM_THE_KIT.md` |
| The neutral export | `scripts/export_for_adoption.py` (deny list `scripts/export-deny.txt`: private repository only, never exported) |

## 3. How changes move

1. Work on a lane branch off the dev trunk; test-first; `python tools/battery.py --fast` (0 FAIL; UNKNOWN only for a
   tool the machine lacks).
2. Merge into the dev trunk when its checks are green (no approval on `dev`, KDEC-073).
3. **Hosted qualification** runs on a public mirror of a neutral export (features a private plan lacks, such as
   GitHub attestations, are available there): export the trunk with `scripts/export_for_adoption.py --out <dir>`
   into a fresh clone of the mirror's candidate branch, keep the mirror's own CODEOWNERS owner (the copy names its
   real owner, or the self-test refuses the placeholder team in an exported copy), commit
   "candidate refresh ... (source <sha>)", push, and watch `Self-test` on the mirror's draft pull request. The
   mirror's pull request is **never merged**.
4. Fix every red job on a new lane, test-first, then fast-forward the trunk and refresh the mirror again.

## 4. How to release

1. Cut `release/main-candidate-<n>` as one `merge --no-ff` of the qualified trunk commit into `main`, with
   its release notes (the release notes file lives on `main` and the release branches, not on the dev trunk);
   overlays are not carried on the release branch.
2. Open its pull request into `main`; `Self-test required` must be green on it (its own context check
   `tests/check_context_current.py` needs `current-state.md` reconciled against the release head).
3. The owner approves and merges with a merge commit. Nothing else merges to `main`.
4. A recipient package is a profile export of the release head (`scripts/export_for_adoption.py --profile <name>
   --zip <path>`), checked with its own export safety and self-test.

### 4a. Publishing a release to the public mirror (added 2026-12-02 for Release 5 as v0.5.0)

Until 2026-12-02 public publication rested on precedent only (public pull request #8, `release-2` into the public
`main`, merged with a merge commit and tagged v0.2.0). The order below is that precedent written down. Every push to
the public mirror, and every merge or tag there, is asked of the owner first; a lane never pushes to the mirror.

0. **Preconditions (OWNER).** The owner lifts the release hold and rules whether the release is a new
   `release/main-candidate-<n>` or a refresh of the held one. Every release-sweep UNKNOWN is decided: either its
   table entry places it elsewhere, or it is the one dated acceptance (KDEC-079: `prove_kit_harness_pair.py`,
   accepted until 2027-01-01 while the App credential is absent and the harness pin in `.github/harness-pair.json`
   is null; the sweep prints an ACCEPTED-UNKNOWN line, never a pass, and blocks again the day after).
1. **Export the trunk to the mirror and qualify it** (section 3, step 3). In a fresh clone of the mirror's
   candidate branch (`release-5-candidate` for Release 5), lay the neutral export of the qualified trunk commit
   over it (`python3 scripts/export_for_adoption.py --out <dir>`, or the incremental `--into <clone> --apply`),
   keep the mirror's own CODEOWNERS owner, commit "Release <n> candidate refresh ... (source <trunk sha>)", push
   (OWNER approval), and watch `Self-test` on the mirror's draft candidate pull request until every job is green,
   tree-clean included (it runs as a release there). That candidate pull request is never merged.
2. **Run the private release** (section 4, steps 1-3): `git checkout -b release/main-candidate-<n> origin/main`,
   `git merge --no-ff <qualified trunk sha>`, release notes, no overlays; reconcile `current-state.md` against the
   release head (private repository only); pull request into the private `main`; `Self-test required` green; the
   OWNER merges with a merge commit.
3. **Open the public release pull request.** Branch `release-<n>` (Release 5: `release-5`) off the public `main`.
   Lay the neutral export (no profile) of the PRIVATE release head, the private `main` merge commit, over it, keep the
   mirror's CODEOWNERS owner, commit "v0.<n>.0 -- <summary> (source <private main sha>)", push (OWNER approval), and
   open a pull request `release-<n>` into the public `main`. Its `Self-test` must be green; it runs as a release
   (`KIT_SWEEP_RELEASE` true), so any undecided UNKNOWN blocks it.
4. **Merge with a merge commit (OWNER).** The owner merges the `release-<n>` pull request into the public `main` with
   a merge commit, never a squash or rebase.
5. **Tag (OWNER approval).** `git tag v0.5.0 <public merge sha>` then `git push origin v0.5.0`: a lightweight tag on
   the merge commit, as v0.2.0 was. A GitHub Release for the tag is optional.
6. **After.** The push to the public `main` re-runs `Self-test` as a release and it must stay green. Consumers pin the
   40-hex commit, not the tag. Update the Released row in section 1 and the continuation record with the public
   commit and the tag.

## 5. What is held, and what is owed

| Item | State |
|---|---|
| Release 5 pull request into `main` | HOLD (owner). Do not merge, rebase or retarget it. |
| Dependabot azurerm 5 pull request | open; superseded by KDEC-071 on the trunk; close once the fix reaches `main` |
| Dependabot actions-group pull request | open; not reviewed in this revision |
| The 30-day evidence-age default (KDEC-070) | PROPOSED, not ratified; configurable per tier |
| KDEC-071, 072, 074 | APPROVED by the owner 2026-11-30 (decisions.md records the provenance); their mitigations keep their own status |
| KDEC-069, 073 | PROPOSED (owner-directed, proven offline and on the hosted mirror where stated) |
| A hosted UNKNOWN at a release (KDEC-074, 2026-11-30) | blocks: the tree-clean sweep exits 2 on an UNKNOWN its table does not place elsewhere; `prove_kit_harness_pair.py` is UNKNOWN hosted until the kit-harness pair credential exists (KDEC-058) |
| The kit-harness pair at a release (KDEC-079, owner 2026-12-02) | ACCEPTED-UNKNOWN (not a pass) until 2027-01-01, for that one test and one reason (App credential absent, harness pin null); blocks again on 2027-01-02, when the pin is set, or on any other UNKNOWN. Close it before then: the App and pin, plus a workflow-decided sweep entry (risks.md R-50) |
| A hosted promotion dev -> uat -> prod | owed (KDEC-070 M4) |
| Linux-only and tool-dependent checks | run hosted under `Self-test required`; on Windows they read UNKNOWN |
| Adoption records for external providers | owed in each organisation's own copy (`docs/operations/SCANNER_OBLIGATIONS.md`) |
