# Developer safety rails

The delivery control surface starts long before CI:

```
workstation → commit → push → PR → CI → merge → deploy
```

Securing only CI misses four earlier, cheaper chances to stop a mistake. This directory covers them.

| Directory | Purpose |
|---|---|
| `gitignore/` | Baseline ignore rules for secret, state, and artifact classes. Templates stay trackable via negations. |
| `hooks/` | `pre-commit` config — early feedback on the developer's machine |
| `pr-templates/` | PR body requiring evidence, risk, rollback, and independence disclosure |
| `codeowners/` | CODEOWNERS example — routes review and documents the consequential surface |
| `branch-protection/` | Profiles for solo / small-team / critical-service, plus applier JSON; the push ruleset refusing secret files (`push-ruleset-secret-files.json`, `apply-push-ruleset.sh`) |

## Two rules

**1. Defaults are safe; organizations extend, never remove.** The baseline denylist covers common
secret and state classes. A local repo adds to it. Entries are not deleted because something is
"probably fine."

**2. Hooks are feedback; CI is enforcement.** Hooks are bypassable with `--no-verify` and are not
evidence of anything. Treating a green hook as a satisfied control recreates `configured ≠ enforced`
at the developer's desk.

## Setup

```bash
bash developer-safety/gitignore/merge-baseline.sh .                 # merges; never replaces your .gitignore
cp developer-safety/hooks/.pre-commit-config.yaml .
cp developer-safety/hooks/gitleaks-azure.toml .gitleaks.toml        # the rules the kit's CI secret scan enforces
cp developer-safety/pr-templates/PULL_REQUEST_TEMPLATE.md .github/

pip install pre-commit
pre-commit install && pre-commit install --hook-type pre-push
pre-commit run --all-files      # expect noise on first run; triage, don't blanket-ignore
```

Run these from your repository with the kit checked out beside it (the paths above are the kit's;
`<kit>/developer-safety/...` if it lives elsewhere). What each piece does in YOUR repository:

- **`.gitleaks.toml`** is the kit's `developer-safety/hooks/gitleaks-azure.toml`, copied to your
  repository root. The gitleaks hook reads it there (`--config .gitleaks.toml`); the kit-relative
  path exists only inside the kit. Re-copy it when you move your kit pin: the CI secret scan carries
  the same rules inline, so the hook and the gate then agree.
- **No `.secrets.baseline`.** Do not commit a detect-secrets baseline: the kit's enforcing CI
  gitleaks reports every `hashed_secret` line in it as `generic-api-key` (measured with the pinned
  gitleaks 8.21.2), so the baseline would block your own security gate. The detect-secrets hook
  runs without one and flags every potential secret in the files you commit; mark a reviewed false
  positive with an inline `# pragma: allowlist secret` comment. Why the kit does not allowlist the
  baseline instead: `tests/prove_precommit_config.py` C5.
- **Stack-conditional hooks.** ruff, pytest (pre-push), shellcheck and the terraform hooks name the
  files they read, so a repository without Python, shell or Terraform skips them rather than failing
  every push. Add your own stack's fast tests to the pre-push stage the same way.
- **Pinned by commit SHA.** Every hook repository is pinned by full SHA with its release in a
  comment; the tools the kit also runs in CI (gitleaks, detect-secrets, shellcheck, actionlint) carry
  the same release CI runs (`.github/tool-pins.json`).

Then apply the push ruleset that refuses secret files server-side, where no local hook runs (Tines
GitSync, the web editor, bots): `bash developer-safety/branch-protection/apply-push-ruleset.sh
<owner>/<repo>`, and enable push protection where it is licensed. See `docs/adoption/LEAK_GATES.md`.

Then pick a branch-protection profile — see `branch-protection/PROFILES.md`. **The invariant is the
same at every team size; only the mechanism for achieving independence changes.**
