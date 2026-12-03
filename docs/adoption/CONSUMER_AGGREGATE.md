# One required check that enforces the verdict (scan-only repositories)

**Since 2026-12-02 (consumer adoption defects K3, K4, K14; KDEC-078 PROPOSED).**

## Why `security / Security gate` alone is not enough here

The security gate job **passes** `DECISION_REQUIRED` and every advisory. Only a **deploy** refuses them
(POLICY_REGISTER.md, "What the gate emits"). A repository that deploys nothing and requires only that job
merges a change whose verdict is "a person must decide". So a scan-only repository requires **one
aggregate job of its own** that reads the verdict -- and the kit ships that job's logic, so you do not
write it:

- the composite action `.github/actions/consumer-verdict` (calls `scripts/consumer_verdict.py` from the
  kit at the commit you pin);
- the KDEC-076 rule for your own dated acceptances (`scripts/acceptance_scope.py`): an expired one blocks
  every release and every change inside its scope, and only warns on other changes. Nothing renews it.

A repository that **deploys** through the kit keeps `security / Security gate` plus its deploy: the
deploy refuses `DECISION_REQUIRED`. It may still use this aggregate.

## The pattern: one workflow, one required check

An aggregate can only `needs:` jobs **in its own workflow**, so everything it judges lives in one file.
`kit init` writes `security.yml` and `dependabot-config-check.yml` separately: fold the Dependabot check
into `security.yml` as a job (as below) and delete the separate file. **`kit init` renders its starter files on every
run**, so a re-run can bring `dependabot-config-check.yml` back: read its pull request's diff and delete
the file again, or the check runs twice.

```yaml
# .github/workflows/security.yml (scan-only repository)
name: Security
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
  workflow_dispatch:
permissions:
  contents: read
  security-events: write
  actions: read
  pull-requests: read
jobs:
  security:
    uses: YOUR_ORG/secure-cicd-kit/.github/workflows/reusable-security.yml@<kit sha>
    with:
      environment: prod
      node_version: '24'            # match your .nvmrc / engines
  policy:
    uses: YOUR_ORG/secure-cicd-kit/.github/workflows/workflow-policy-check.yml@<kit sha>
  dependabot-config:
    uses: YOUR_ORG/secure-cicd-kit/.github/workflows/reusable-dependabot-config-check.yml@<kit sha>
    permissions:
      contents: read
      pull-requests: read
  # your own build/test jobs go here and into `needs` below

  checks-required:
    name: Checks required          # THE ONE REQUIRED STATUS CHECK
    if: always()                   # it must run when a job it needs failed or was skipped
    needs: [security, policy, dependabot-config]
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: read
    steps:
      - uses: actions/checkout@<sha> # v7.0.1
        with:
          persist-credentials: false
      - uses: YOUR_ORG/secure-cicd-kit/.github/actions/consumer-verdict@<kit sha>
        with:
          needs: ${{ toJSON(needs) }}
          require-jobs: security,policy,dependabot-config
          policy-job: policy
          dependabot-job: dependabot-config
          require-rung: run                         # what your policy register sets
          acceptances: .security/consumer-acceptances.json   # optional
```

Then require **only** `Checks required` in the branch ruleset (BRANCH_PROTECTION_SETTINGS.md section 3).
Every other job is already judged by it: a skipped, cancelled or failed job fails it.

## What passes

| check | passes when |
|---|---|
| every job in `needs`, and every job in `require-jobs` | `result` is `success` (skipped, cancelled, failed, missing = FAIL) |
| `routing_result` of the security job | `PROCEED`, or `PROCEED_WITH_ADVISORY` whose every named cause is a register exception the kit validated (`SECRET_EXCEPTION_ATTRIBUTED`, `KNOWN_EXPLOITED_EXCEPTION_ATTRIBUTED`) or an in-force acceptance. `DECISION_REQUIRED`, `BLOCKED`, an empty verdict, or an advisory with no named cause FAIL |
| `scanner_obligations` | `SATISFIED`, or its state accepted as cause `OBLIGATION_<state>` |
| `rung_effective` (with `require-rung`) | at the rung or above; below it FAILS on a push to the default branch, WARNS on a pull request (the kit reads the register from the default branch only) |
| policy `routing_result` (with `policy-job`) | `PROCEED` |
| Dependabot `state` (with `dependabot-job`) | `OK` or `NOTHING_TO_CHECK` |

## Your acceptances (optional)

```json
{"schema": "kit-consumer-acceptances/1",
 "acceptances": [{"id": "ACC-1", "cause": "COVERAGE_PARTIAL", "match": "codeql",
                  "reason": "CodeQL publication refused: no Code Security licence (KNOWN_DEFECTS D-10)",
                  "requested_by": "dev-a", "approver": "sec-lead", "ticket": "SEC-123",
                  "decided_on": "2026-12-02", "expires": "2027-01-31", "scope": [".github/workflows/**"]}]}
```

The approver is never the requester; the ticket is a work-item key; `expires` is at most 90 days after
`decided_on`; `scope` lists the paths the accepted gap covers. One invalid entry makes the whole file
untrusted and the check fails. Register exceptions (secrets, known-exploited CVEs) are **not** accepted
here: they belong in the policy register, where the kit validates them.

The run summary lists every row (PASS, WARN, FAIL) and why; an acceptance no run used is a warning, so a
closed gap's acceptance is removed rather than left to cover the next one.
