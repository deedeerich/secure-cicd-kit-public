# Scanner obligations: what a repository must be scanned for, and who may provide it

```
Status:    KDEC-069, PROPOSED (owner direction 2026-11-18, approved 2026-11-24). Built and proven offline.
Policy:    scanner-obligations.json (kit root; protected: governance-profile.json scanner_floor class)
Evaluator: scripts/scanner_obligations.py, run by .github/actions/scanner-obligations in the security gate
Proof:     tests/prove_scanner_obligations.py
```

## 1. The rule

**Discovery decides what is owed. A token decides only whether a provider can run.**

- **Obligation.** What the repository contains and what the run pushes or deploys (the plan's discovery, the image
  it scans, WordPress found in the tree), matched against `required_when` in the versioned policy. No token, secret
  or environment variable is read to decide it.
- **Providers.** Each obligation lists the scanners that may satisfy it, and the coverage aspects each one gives. A
  partial replacement shows the exact aspects it leaves uncovered (`PARTIAL`).
- **Lifecycle.** Core providers are adopted by default. An external one (`ext-<name>`, the KDEC-028 row name) is an
  option until a record adopts it. An adopted provider that did not run, with no retirement record, is
  **UNAVAILABLE**, whatever its token says.
- **Satisfaction.** A required aspect no adopted provider covers is a visible **COVERAGE_GAP**. It needs a
  time-bound acceptance by the risk owner, or a control retirement.

## 2. What the gate does with it

| state | crawl | walk, run, or no resolved policy |
|---|---|---|
| SATISFIED, NOT_REQUIRED, CONTROL_RETIRED, REMOVED_BY_EXCEPTION | proceed | proceed |
| UNAVAILABLE (adopted provider did not run) | advisory, cause SCANNER_DID_NOT_RUN | refused |
| COVERAGE_GAP, PARTIAL | advisory, cause SCANNER_DID_NOT_RUN | refused until accepted or retired |
| GAP_ACCEPTED | advisory, cause COVERAGE_PARTIAL, assurance PARTIAL | the same: never PASS |
| not evaluated (the composite crashed, the policy was refused) | refused | refused |

DAST is a promotion-phase obligation: it is judged against the deploy evidence, not at the pull-request gate.

## 3. The records (each is one entry in `scanner-obligations.json`, merged to `main` with its approval)

**Adopt an external provider** (your organisation connected it and expects it to run):

```json
{"provider": "ext-sonar", "state": "ADOPTED", "on": "2026-11-25", "by": "<login>"}
```

**Retire a provider** (the licence was not renewed, the tool was replaced). One line; it never retires the control:

```json
{"provider": "ext-sonar", "state": "RETIRED", "on": "2026-11-25", "by": "<login>", "reason": "not renewed", "replaced_by": "semgrep"}
```

Both go in `provider_lifecycle`, which is history: append, never edit. The last record per provider wins.

**Accept a coverage gap for a time.** `accepted_by` must be the `risk_owner`. It lives at most
`acceptance_max_days` (90) from `decided_on`:

```json
{"obligation": "wordpress-components", "aspects": ["wordpress-themes"], "accepted_by": "<risk owner>",
 "risk_owner": "<risk owner>", "decided_on": "2026-11-25", "expires": "2027-02-20", "reference": "RISK-12"}
```

**Retire a control.** This is a security decision. The `main` approval authorises the change, but the residual risk
is accepted by the risk owner named in the record:

```json
{"obligation": "...", "decided_by": "<security approver>", "risk_owner": "<risk owner>",
 "residual_risk_accepted_by": "<risk owner>", "decided_on": "2026-11-25", "reference": "SEC-DEC-3"}
```

**Remove an obligation from one repository.** The exception lives in the governed policy (`obligation_exceptions`,
approved by someone other than its requester, never a bot, with an expiry). The repository's own
`.kit/obligations.json` only names it:

```json
{"remove": [{"obligation": "image-scan", "exception_ref": "SEC-41"}]}
```

A repository may also **add** an obligation for itself (`{"declare": [{"obligation": "dast", "why": "..."}]}`). It can
never remove one by its own word: that is `REMOVAL_REFUSED`, and the obligation stays.

## 4. Findings from a retired tool

A finding keeps its identity. The retired tool's absence never closes it. A replacement's clean result closes it
**only with shown equivalence**:

- the same issue type;
- the same location (in the replacement's scope and its path inventory);
- the relevant version (the replacement completed, on a recorded commit or artifact digest);
- detection capability (the policy says the replacement detects that issue type).

Otherwise it is `RESCAN_PROVIDER_RETIRED_NO_EQUIVALENCE`. It waits for a verifier who is not the fixer, or an
authorised disposition (`docs/ticketing/SEPARATION-OF-DUTIES.md` section 5).

## 5. Add a new provider (a scanner the kit does not ship)

1. **Make it report.** The provider writes the report part's per-scanner state file `state-<identity>.json`
   (`scanner`, `applicability`, `execution`), as the KDEC-028 external rows do
   (`docs/adoption/EXTERNAL_FINDINGS_SONAR_AIKIDO.md`). Only that file says whether it ran; its token never does.
2. **Name it under the obligation it serves**, in `scanner-obligations.json`, with the aspects it covers and the issue
   types it detects (the `detects` list is what lets a replacement close a retired tool's finding):

   ```json
   {"provider": "ext-newtool", "kind": "external", "coverage": ["source-flaws"], "detects": ["sast"],
    "identities": ["ext-newtool"]}
   ```

   Covering fewer aspects than the obligation needs is allowed: the run shows `PARTIAL` with the exact aspects left.
3. **Adopt it** with an `ADOPTED` line in `provider_lifecycle` (section 3). Until then it is an option that blocks
   nothing when it does not run.
4. **Prove it:** `python3 scripts/scanner_obligations.py check --policy scanner-obligations.json` and
   `python3 tests/prove_scanner_obligations.py`. The policy is protected: the change goes to `main` with its
   CODEOWNERS approval and a `docs/assurance/PROTECTED_CHANGE_LOG.md` line.

To **retire** it later, add the one-line `RETIRED` record (section 3); never delete the provider entry, or the
history of what covered the obligation is lost. If it was the only provider of an aspect, the run then shows the gap.

### See what a lifecycle change does before you merge it (offline)

`check` only says the policy is well formed. To see what an `ADOPTED` or `RETIRED` line, a gap acceptance or a
control retirement **does to a repository**, run `evaluate`, the command the gate itself runs. Run it against a past
run's evidence:

1. Download that run's report: `gh run download <run id> --repo <org>/<repo> -n security-report-1 -D past`. The
   per-scanner state files are `past/state-*.json`.
2. Write that run's discovery as a flat JSON object of the discovered stacks, for example `{"python": true}` or
   `{"python": true, "node": true}`. Each key `<k>` set to true is the signal `discover.<k>` that `required_when`
   names. The keys must be at the top level. A nested object such as `{"discover": {"python": true}}` matches
   nothing, so it silently reports the discovery-based obligations (for example `source-sast`) as not required.
3. Evaluate under the edited policy, at the stage you care about:

   ```bash
   python3 scripts/scanner_obligations.py evaluate --policy scanner-obligations.json \
       --states past --discovery '{"python": true}' --stage crawl --json-out after.json
   ```

   A retired provider shows `"status": "RETIRED"` with its `by`, `on`, `reason` and `replaced_by`, and the gate line
   lists it under `retired_providers`. The obligation stays `required: true`. It reads `SATISFIED` only while
   another adopted provider ran. To see the control still owed, delete the other providers' `state-*.json` from a
   copy of `past`. It must then read `UNAVAILABLE` (route ADVISORY at crawl, REFUSED at `--stage run`), never
   `NOT_REQUIRED`. `NOT_REQUIRED` with cause `CONTROL_RETIRED` comes only from a `control_retirements` record.

The past run's own record (`kit-security-record-1`) is never rewritten. Its verdict still reads as it did.

## 6. At a production promotion (KDEC-070, owner ruling 2026-11-25, OWNER-APPROVED)

The security gate's `scanner_obligations` output (`STATE;unsatisfied obligations;accepted gaps`) is passed to the
deploy reusable (the kit templates do it) and recorded in the promotion record. A promotion into **prod** refuses
`PROMOTION_REFUSED_REQUIRED_SCANNER_NOT_RUN` when an obligation was left `UNAVAILABLE`, `PARTIAL` or `COVERAGE_GAP`,
or a `GAP_ACCEPTED` acceptance has expired since the build, unless a valid `required_scanner_exceptions` entry in
`.security/promotion-policy.json` on the default branch permits it (`docs/adoption/USAGE.md`, "What a uat or prod
promotion re-evaluates"). An obligation another qualified provider satisfied reads `SATISFIED` and does not block.
The artefact is never rescanned at promotion.

## 7. Troubleshooting

| you see | it means | do |
|---|---|---|
| `Scanner obligations NOT EVALUATED` | the policy could not be read or the composite crashed: what is owed is unknown | `scanner_obligations.py check`; fix the policy; never an empty list |
| `SCANNER_DID_NOT_RUN` (crawl) / `Required external scanner did not run` (walk, run) | an adopted provider left no completed state row | restore its token or connection, or record its retirement |
| `COVERAGE_GAP` / `PARTIAL` | nothing adopted covers an aspect (or only some) | adopt a provider that covers it, accept the gap for a time, or retire the control |
| `DECLARATION_REFUSED` / `REMOVAL_REFUSED` | the repository tried to remove an obligation on its own word | a governed `obligation_exceptions` entry, or keep the obligation |
| `PROMOTION_REFUSED_REQUIRED_SCANNER_NOT_RUN` | prod: an obligation was unsatisfied at build time | rebuild with the scanner running and promote again, or a valid exception (section 6) |
| `RESCAN_PROVIDER_RETIRED_NO_EQUIVALENCE` | the replacement's clean result does not show the same issue type and location | a verifier who is not the fixer, or an authorised disposition (section 4) |

Every state in plain words: `docs/errors/ERRORS.md`.

## 8. Limits (stated, not hidden)

- The core policy names `ext-sonar`, `ext-wp-vulns` and `ext-zap` as options, never adopted. An organisation that
  runs them adds the adoption records in its own copy of the kit.
- WordPress discovery is a bounded tree read (`wp-includes/version.php`, `wp-config.php`, `wp-content/plugins`,
  `wp-content/themes`, a WordPress Composer package). Neutral discovery does not compute it yet.
- Coverage aspects are coarse: one `source-flaws` aspect for SAST. Per-language fitness stays with the capability
  selection (`scanner-registry.yaml`).
- The ticket path compares issue types only when a coverage row or the ledger observation declares them. Where
  neither does, equivalence is not shown, and the finding waits for a person.
