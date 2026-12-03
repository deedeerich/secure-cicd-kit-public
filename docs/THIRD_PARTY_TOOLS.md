# Third-party tools and data the kit runs

No license is granted for the kit itself yet, and all rights are reserved. This repository holds **no
third-party source code, binaries, rule packs or vulnerability data**. The workflows download the tools
and data below **at runtime**, on the runner of the repository that calls them, pinned by version and,
where the vendor publishes one, by digest. Each keeps its own licence and terms. Whoever runs the
workflows accepts those terms by running them, just as if they had installed the tool themselves.

Nothing here is legal advice. Read each project's own licence before you rely on it.

## Terms that change what you may do

| tool or data | licence / terms | what it means for you |
|---|---|---|
| **Semgrep Registry rules** (`p/default`, `p/security-audit`, `p/owasp-top-ten`, `p/xss`, `p/php`, `p/java`, `p/csharp`, `p/kotlin`) | Semgrep Rules License v1.0 | Fetched by Semgrep at runtime from the Semgrep Registry, **never copied into this repository**. Free for internal use; the licence forbids redistributing the rules or offering them in a competing product or service. Do not vendor them into a copy of the kit. The kit's own Semgrep rules (for example `.github/actions/sast-mobile/mobile-config.semgrep.yml`) are kit-authored and, like the rest of the kit, not yet licensed. |
| **CodeQL** (`github/codeql-action`) | GitHub CodeQL Terms and Conditions | Free on public (open-source) repositories and for academic research. A **private** repository needs GitHub Code Security (GitHub Advanced Security). The kit already reads code scanning as `UNAVAILABLE` on a private repository without it and caps the CodeQL row at `PARTIAL` (known defect D-10, [KNOWN_DEFECTS.md](KNOWN_DEFECTS.md)); it never treats that as clean. Uploading other tools' SARIF with `upload-sarif` is not use of the CodeQL CLI. |
| **Trivy vulnerability and Java databases** | Built from upstream advisories under their own terms (for example the GitHub Advisory Database, CC-BY-4.0; NVD, public domain; distribution advisories under their own terms) | Downloaded by Trivy at runtime. The optional feed mirror ([FEED_MIRRORS.md](adoption/FEED_MIRRORS.md)) re-hosts it in **your own private storage, for internal use only**: never make a mirror public. |
| **NVD data** (via the Dependency-Check datafeed or the NVD API) | US-government work, public domain; NVD terms of use | This product uses the NVD API but is not endorsed or certified by the NVD. |
| **OSV data** (`osv-scanner`) | Per source; many sources CC-BY-4.0 | Queried at runtime; the kit does not redistribute it. Attribute the sources if you republish results that contain their text. |
| **CISA Known Exploited Vulnerabilities catalogue** | CC0 | None. |

## Copyleft tools run as separate programs

These tools are under GPL or LGPL. The kit **invokes each as a separate program**: it downloads the
release (or uses the runner's distribution package), runs it, and reads its output. It never links to
them and never ships their binaries, so their copyleft terms do not extend to the kit. Keep it that way:
do not vendor their binaries or source into a copy of the kit.

| tool | licence |
|---|---|
| shellcheck | GPL-3.0 |
| hadolint | GPL-3.0 |
| cppcheck | GPL-3.0 |
| flawfinder | GPL-2.0-or-later |
| Semgrep CE (engine) | LGPL-2.1 |
| mobsfscan | LGPL-3.0 |

## Everything else (permissive)

Run at runtime, permissive licences, no special obligation for a user of the workflows:

- GitHub Actions the workflows call by commit SHA: `actions/*`, `azure/login`, `docker/*`, `dorny/paths-filter`,
  `dependabot/fetch-metadata` (MIT); `bridgecrewio/checkov-action` (Apache-2.0); `hashicorp/setup-terraform` (MPL-2.0).
- Trivy, Checkov, OSV-Scanner, OWASP Dependency-Check, detect-secrets, Syft (Apache-2.0); gitleaks, actionlint,
  zizmor, bandit, PyYAML, ESLint (MIT or similar permissive licences); gosec (Apache-2.0).
- The Terraform provider `hashicorp/azurerm` used by `infra/feed-mirrors` (MPL-2.0), downloaded by `terraform init`.
- Container images the test fixtures pull at test time (for example `busybox`, `ubuntu`); the kit never publishes them.

Versions and digests are pinned in `.github/tool-pins.json`, `.github/actions/selftest-tools/action.yml` and
the workflows' `uses:` lines. When a tool is added, add its row here, and record its attribution if it is ever bundled rather than
fetched.
