# Adding to the kit: a scanner provider, a language, an obligation, a gate check, an error code

```
Audience:  a maintainer of the kit repository (not an application team)
Method:    test-first (CONTRIBUTING.md): write the failing proof, then the change, then the battery
Checked:   tests/check_maintainer_guides.py (every path and command named here exists; it runs in the self-test)
```

Every addition below has the same shape: **a failing proof first, then the change, then the guard that would have
caught you forgetting a step.** The guards are listed so you know which red you will see if you miss one. Run
`python tools/battery.py --fast` before you push (UNKNOWN means a tool is missing on your machine, never a pass),
and open the pull request into `dev`; `Self-test required` must be green.

## 1. Add a scanner provider

### 1a. An external provider (a tool your organisation runs outside the kit: Sonar, ZAP, a WordPress scanner)

This needs no workflow change. Follow `docs/operations/SCANNER_OBLIGATIONS.md` section 5:

1. The tool reports a state row `state-<identity>.json` (`docs/adoption/EXTERNAL_FINDINGS_SONAR_AIKIDO.md`).
2. Name it under the obligation it serves in `scanner-obligations.json` (coverage aspects, `detects`, `identities`).
3. Adopt it with an `ADOPTED` line in `provider_lifecycle`.
4. Prove it: `python3 scripts/scanner_obligations.py check --policy scanner-obligations.json` and
   `python3 tests/prove_scanner_obligations.py`.

### 1b. A core scanner (a job the kit's security workflow runs)

| # | Step | File | The guard that fails if you skip it |
|---|---|---|---|
| 1 | A seeded fixture the scanner must find, and its row in the negative-test manifest | `tests/consumer-fixture/`, `tests/negative-test-manifest.json` | `tests/prove_negative_test_manifest.py` |
| 2 | A hollow fixture: the scanner ran and found nothing must not read as clean | `tests/prove_hollow_scan.py` | the same proof |
| 3 | The job (or its composite under `.github/actions/<name>`), pinned by SHA and by digest | `.github/workflows/reusable-security.yml` | `tests/check_action_pins.py`, `tests/check_actionlint.py` (a new `$/` reference needs a classified row in `docs/assurance/ACTIONLINT_BASELINE.md`) |
| 4 | Its registry row (class `scanner`), the gate's `needs:` and the gate's scanner loop | `scanner-registry.yaml` | `tests/check_scanner_registry.py` |
| 5 | Its capability in the protected floor | `capability-floor.json` | `scripts/capability_floor.py --check-tree` |
| 6 | Its provider entry under every obligation it can satisfy | `scanner-obligations.json` | `tests/prove_scanner_obligations.py` |
| 7 | Any new state word registered (with semantics, namespace, transitions) | `assurance-taxonomy.yaml` | `scripts/reconcile_taxonomy.py` |
| 8 | A plain-English entry for every new refusal (section 5 below) | `docs/errors/errors.json` | `scripts/plain_errors.py check` |
| 9 | Its walkthrough row, and a change-log line naming every guarded path changed | `docs/architecture/code-walkthrough/`, `docs/assurance/PROTECTED_CHANGE_LOG.md` | `tests/check_code_walkthrough_coverage.py`, `scripts/protected_paths.py --check-change` |
| 10 | The workflow stays under the size line | — | `tests/check_workflow_size.py` (fails at 475 KB) |
| 11 | A positive beside every negative | `docs/assurance/POSITIVE_NEGATIVE_MATRIX.md` | `tests/check_positive_negative_pairing.py` |

## 2. Add a language or stack

1. **Discovery** reports it: an output in `.github/actions/discover/action.yml` (true/false, with the files that
   decide it), and the discovery tests (`tests/test_discovery.py`, `tests/prove_platform_discovery.py`).
2. **kit init** recognises it: the stack-file table in `scripts/kit_init.py` (an unrecognised repository is
   `KIT_INIT_STACK_UNKNOWN`; kit init never guesses). Proof: `tests/prove_kit_init.py`.
3. **A fixture** under `tests/consumer-fixture/full/<language>/` with a seeded finding, and its expected signal in
   `tests/consumer-fixture/full/EXPECTED_SIGNALS.json`.
4. **A scanner covers it**: either an existing scanner's floor (for example a Semgrep ruleset or a CodeQL leg) or a
   new core scanner (section 1b). If an obligation should now apply, add the discovery signal to its
   `required_when` (section 3).
5. Document the new language in `docs/adoption/USAGE.md` (the language and `iac_mode` semantics).

## 3. Add an obligation (a control every matching repository owes)

1. Write the proof first in `tests/prove_scanner_obligations.py`: the signal present makes it required; absent, it
   is `NOT_REQUIRED`; no adopted provider makes it a visible `COVERAGE_GAP`.
2. Add the entry to `scanner-obligations.json`: `obligation`, `phase` (`security-gate` or `promotion`), `why`,
   `required_when` (discovery signals), `coverage` (aspects) and `providers`. Raise `policy_version`.
3. `python3 scripts/scanner_obligations.py check --policy scanner-obligations.json`.
4. The policy is protected: CODEOWNERS approval on `main` and a `docs/assurance/PROTECTED_CHANGE_LOG.md` line.
5. A production promotion will now refuse a build that left it unsatisfied
   (`PROMOTION_REFUSED_REQUIRED_SCANNER_NOT_RUN`; `docs/adoption/USAGE.md`).

## 4. Add a gate check (a new reason the security gate refuses or advises)

1. Prove it at the shipped step, not a copy: the proofs extract the gate's own `run:` block (see
   `tests/prove_report_and_gate.py` and `tests/prove_scanner_obligations.py` G1/G2 for the pattern).
2. The refusal is named: a registered word (`assurance-taxonomy.yaml`), an `::error title=<word>::` annotation and
   a step-summary line, and, if it can advise instead of block, a registered `advisory_cause`.
3. A skipped or crashed check is never green: route "not evaluated" to a refusal (`tests/prove_unknown_never_passes.py`).
4. If a deploy must read it, add it to the security workflow's outputs and the deploy reusables' inputs, and pass it
   in `templates/build-deploy.yml` and `templates/build-deploy-static.yml` (as `scanner_obligations` is).
5. Additive safeguards are welcome only where they never block by being redundant: a second check of the same
   fact must agree with the first, never refuse on its own reading of it.

## 5. Add an error code

1. Register the word in `assurance-taxonomy.yaml` (definition and rule), in its namespace.
2. Add the plain-English entry under `entries` in `docs/errors/errors.json`: `what`, `why`, `fix`, `link`.
3. `python3 scripts/plain_errors.py render --write` (regenerates `docs/errors/ERRORS.md`) and
   `python3 scripts/troubleshooting_table.py render --write` (regenerates `docs/operations/TROUBLESHOOTING.md`).
4. `python3 scripts/plain_errors.py check`, `python3 scripts/troubleshooting_table.py check`,
   `python3 scripts/reconcile_taxonomy.py`.

## 6. Before the pull request

`python tools/battery.py --fast` reads `.github/workflows/self-test.yml`, so it runs exactly what the hosted
required check runs, except the steps it lists as hosted-only (`tools/battery.py --list`). Then
`docs/explainer/10-CHANGE-LOG.md` (what changed and which parts), and a decision record in
`.context/products/secure-cicd-kit/decisions.md` (private repository only; an exported copy keeps its own register) for anything a reviewer must approve.
