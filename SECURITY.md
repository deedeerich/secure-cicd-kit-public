# Security policy

The secure CI/CD kit is a set of reusable GitHub Actions workflows, composite actions and scripts that
other repositories call to scan, gate and deploy their code. A defect in it can weaken the gate of every
repository that pins it, so reports are welcome and taken seriously.

## Supported versions

Only the **latest release** receives security fixes. Today that is **Release 5**, the newest commit on
the public repository's default branch `main`. Earlier releases (Release 1 to Release 4, the `v0.1.x`
and `v0.2.0` tags) are not patched: move your pin to the newest commit on `main`.

| version | supported |
|---|---|
| Release 5 (latest commit on `main`) | yes |
| anything older | no |

Consumers pin the kit by commit SHA, so a fix reaches you only when you move your pin. The fix's
advisory names the first commit that carries it.

## Reporting a vulnerability

**Report privately through GitHub, never in a public issue, discussion or pull request.**

1. Open the public repository's **Security** tab.
2. Choose **Report a vulnerability** (GitHub private vulnerability reporting). This opens a draft
   security advisory that only you and the maintainers can see.
3. Include what you can: the affected workflow, action or script and the commit you tested; the steps
   or a minimal caller that reproduces it; the impact you expect (for example, a gate that passes when
   it should block, a secret exposed to a fork, a token granted more permission than a job needs); and
   any fix you suggest.

There is no security email address. If private reporting is unavailable to you, open a public issue
that says only that you have a security report and asks for a private channel. Do not include any
detail of the vulnerability in it.

## What to expect

The kit has a single maintainer, so every time below is a **best-effort target, not a guarantee**.

| step | target |
|---|---|
| acknowledge the report | within 7 days |
| first assessment (accepted, needs more information, or out of scope) | within 21 days |
| fix or documented mitigation for an accepted report | as fast as its severity warrants; we will tell you the plan and keep you updated in the advisory |
| public disclosure | coordinated with you, through a GitHub security advisory once a fix is available, normally within 90 days of the report |

You are credited in the advisory unless you ask not to be. There is no bug bounty.

## Scope

In scope: the contents of this repository as published, at the latest release.

- The reusable workflows (`.github/workflows/reusable-*.yml`, `workflow-policy-check.yml`,
  `verify-azure-oidc.yml`) and the composite actions under `.github/actions/`.
- The scripts they run (`scripts/`) and the starter callers in `templates/`.
- Defects that let a consumer's gate report a verdict it should not (a blocking finding that passes,
  a scanner that did not run shown as clean), expose a secret or an OIDC token, grant a job more
  permission than it declares, let fork-controlled code run with secrets, or deploy something the
  gate did not approve.

Out of scope:

- The deliberately vulnerable fixtures under `tests/` (they exist so the scanners can be proven to
  detect them; each is listed in `tests/negative-test-manifest.json`).
- Vulnerabilities in third-party scanners, actions or runners the kit calls. Report those to their
  own projects; tell us too if the kit's pin or configuration makes them worse.
- A consumer's own misconfiguration (for example a ruleset that does not require the gate), unless
  the kit's documentation told them to configure it that way.
- Findings that need a compromised GitHub account, organisation owner or runner host to begin with.
- Denial of service against GitHub-hosted runners, and social engineering.

## Safe harbor

We will not pursue or support legal action against anyone who researches and reports a vulnerability
in good faith under this policy. Good faith means you:

- test only against repositories, organisations and cloud accounts you own or are authorised to test,
  never against other users of the kit;
- avoid privacy violations, destruction of data, and interruption or degradation of services;
- do not use a vulnerability beyond what is needed to demonstrate it, and do not keep any data or
  credential you come across;
- report it privately as above and give us reasonable time to fix it before any public disclosure.

If you are unsure whether something is authorised, ask in a private report first. This safe harbor
covers only the maintainers of this project; it cannot grant permission on behalf of GitHub, a cloud
provider or any other third party.
