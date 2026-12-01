# Taking away from the kit: retiring a provider, obligation, workflow, check or setting without losing history

```
Audience:  a maintainer of the kit repository
Rule:      retiring a TOOL never retires the CONTROL; removing a thing never removes its findings, its coverage
           record or its history. Every removal is a recorded decision, approved on main.
Checked:   tests/check_maintainer_guides.py (every path and command named here exists; it runs in the self-test)
```

The pattern is the one `docs/operations/SCANNER_OBLIGATIONS.md` uses for providers, applied to everything:

1. **Record, don't delete.** Add a retirement record (who, when, why, what replaces it). Never remove the old entry
   or row that history refers to.
2. **Show what is left uncovered.** If nothing replaces it, the gap is visible (a `COVERAGE_GAP`, a `BREACHED`
   floor, a named refusal) until a risk owner accepts it for a time or retires the control.
3. **Keep the findings.** Open findings keep their identity; the tool's absence never closes them
   (`RESCAN_PROVIDER_RETIRED_NO_EQUIVALENCE` until equivalence is shown or a second person decides).
4. **Main approves.** The change merges to `main` with its CODEOWNERS approval and a
   `docs/assurance/PROTECTED_CHANGE_LOG.md` line; the residual risk is accepted by the risk owner named in the record.

## 1. Retire a scanner provider

`docs/operations/SCANNER_OBLIGATIONS.md` sections 3 to 5: a one-line `RETIRED` record in `provider_lifecycle`
(`on`, `by`, `reason`, `replaced_by`). Never delete the provider entry. Its findings close only on shown equivalence
(section 4 there).

## 2. Retire an obligation (a control)

This is a security decision, not a tooling one. Add a `control_retirements` record in `scanner-obligations.json`
(`decided_by`, `risk_owner`, `residual_risk_accepted_by` = the risk owner, `decided_on`, `reference`). The obligation
then reads `CONTROL_RETIRED` on every run, so the retirement stays visible. For one repository only, use a governed
`obligation_exceptions` entry with an expiry instead (the repository may never remove it on its own word:
`REMOVAL_REFUSED`).

## 3. Retire a core scanner job or a capability

The capability floor only shrinks through a **tombstone** (`capability-floor.json`, keys `_shrink` and `_held`):
the capability, its historical scanner identities, the decision, `approved_by`, `decided_on`, the reason, the
uncovered gap, and either a replacement capability in the floor or a gap decision with an expiry. A tombstone is
never deleted. Then remove the job and its `scanner-registry.yaml` row in the same change; the guards are
`scripts/capability_floor.py --check-tree --base-ref <base>` and `tests/check_scanner_registry.py`. The provider
also gets its `RETIRED` line (section 1), so obligations show what it alone covered.

## 4. Retire a reusable workflow, deploy adapter, template or composite

Consumers pin the kit by commit SHA, so a retired workflow keeps working for every caller pinned before the
removal; nothing breaks silently, and nothing is rewritten under them.

1. Announce it in `docs/explainer/10-CHANGE-LOG.md` with the replacement and the last kit commit that carries it.
2. Mark it deprecated for one release first (its `description:` says so, and `docs/adoption/USAGE.md`).
3. Remove it: its walkthrough row (`tests/check_code_walkthrough_coverage.py` refuses a stale row), every proof
   that only it used (`tests/prove_proof_census.py` refuses a proof no workflow runs, and a run line for a missing
   file fails), its `scanner-registry.yaml` row if it had one, and its `docs/assurance/PROTECTED_CHANGE_LOG.md` line.
4. Evidence it already produced stays where it was copied (`docs/operations/EVIDENCE_COPYOUT.md`: 90 days), and
   promotion records still read old records (`docs/adoption/USAGE.md`, "records from before this change ... are
   still read").

## 5. Retire a check (a proof or a guard)

A check is removed only with the reason it no longer protects anything, recorded in the change log and, for a
guarded validator, in `docs/assurance/PROTECTED_CHANGE_LOG.md`. If the property still matters, replace the check in
the same change; `tests/prove_proof_census.py` and `tests/check_selftest_coverage.py` show what the self-test runs.

## 6. Retire a setting

- **An organisation overlay setting** (`overlays/<org>/kit-org-settings.json`): remove the key and run
  `python3 scripts/org_settings.py validate overlays/<org>/kit-org-settings.json`; the kit falls back to the level
  `docs/adoption/SETTINGS_PRECEDENCE.md` gives, which the change log must state.
- **A kit input or variable:** deprecate first (ignored, and said so in its description, as `enable_iac` is), then
  remove after a release. A deprecated input that still changes behaviour is a defect.

## 7. Offboard a repository from the kit

1. Remove its caller workflows (the files kit init wrote are listed, with their hashes, in
   `.kit/kit-init.lock.json`) in one pull request, and remove `security / Security gate` from its ruleset in the same change window.
2. Its open findings and tickets stay in the tracker. Finalising a ticket needs a qualifying kit rescan or an
   authorised person (`scripts/ticket_completion.py`, KDEC-062); a repository that is no longer scanned produces no
   qualifying rescan, so stopping the scans closes nothing. Close or transfer them by disposition, never by absence.
3. Copied-out evidence keeps its retention (90 days); promotion and release records stay in the evidence store.

## What is not mechanised yet (stated, not hidden)

Offboarding (section 7) and workflow retirement (section 4) are procedures, not code: no tool checks that a
deprecated workflow was announced a release ahead, or that an offboarded repository's tickets were dispositioned.
