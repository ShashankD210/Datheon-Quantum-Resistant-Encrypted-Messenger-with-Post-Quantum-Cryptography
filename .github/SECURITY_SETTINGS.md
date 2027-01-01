# GitHub security settings and release evidence

This is an administrator runbook for the Datheon repository. The presence of this file does
not mean the listed GitHub features are enabled. Verify each setting in the repository UI
and record the date, administrator and evidence in the project release record.

## 1. Repository security features

Open **Settings → Code security and analysis** and review:

- **Dependency graph:** enable it so GitHub can identify supported manifests and lockfiles.
- **Dependabot alerts:** enable alerts for vulnerable dependencies.
- **Dependabot security updates:** enable automated security-update pull requests where
  supported. Review and test every update; do not auto-merge cryptographic libraries,
  Rust toolchain changes or GitHub Actions updates.
- **Secret scanning:** enable it where available for the repository's visibility and plan.
- **Push protection:** enable it where available to block supported secret patterns before
  they enter Git history. Keep the repository's local scanner as a supplementary control;
  neither scanner guarantees detection of every secret.
- **Private vulnerability reporting:** enable it under the repository Security settings if
  available. Confirm that the owner can receive a private report and document the response
  process in `SECURITY.md`.

Feature availability depends on repository visibility, organization policy and GitHub plan.
If a setting is unavailable, record that limitation and use an approved alternative; do not
claim the feature is active.

## 2. Actions hardening

Under **Settings → Actions → General**:

- Set the default workflow token permission to read-only.
- Require approval for workflows from outside collaborators or first-time contributors,
  consistent with the maintainer team's operating model.
- Restrict allowed actions to GitHub-authored actions and explicitly approved actions where
  practical. The current workflows pin third-party actions to full commit SHAs; continue
  reviewing those SHAs and their upstream release notes.
- Do not expose repository or environment secrets to untrusted pull-request code.
- Keep deployment or release-publishing credentials in protected GitHub Environments with
  required reviewers and narrowly scoped access, if such credentials are introduced.
- Review workflow permissions and artifact retention whenever workflows change.

The CI workflow also executes `scripts/validate_workflow_security.py` with
regression tests. This fails the build when a workflow lacks an explicit top-level
`contents: read` permission declaration, grants any top-level permission scope
`write`, uses unsupported inline permission syntax, or references an external
action/reusable workflow by a mutable tag or branch instead of a full commit SHA.
It checks direct references only; it does not inspect transitive action dependencies
or verify upstream repository ownership. Where maintainers can use GitHub's generated action dependency
lockfile tooling (`gh actions-lock`), prefer the lockfile because it records transitive
dependencies and source repository identity as well.

The current CI workflow requests `contents: read` at workflow scope. The release workflow
requests `id-token: write` and `attestations: write` only in its build/attest job because
those permissions are needed for GitHub artifact provenance. Do not grant write permissions
to ordinary test jobs without a documented requirement.

## 3. Code scanning

GitHub's repository **default CodeQL setup** is the single owner of code scanning for this project. Do not add or enable an advanced CodeQL workflow while default setup is enabled: GitHub rejects SARIF uploads from advanced configurations in that state. A previous custom workflow was removed after its analysis failed with that exact configuration error. Verify default setup in **Settings → Code security and analysis → Code scanning**: supported languages, query suite, branch coverage, schedule and alert status. Confirm completed scans and triage all alerts; do not infer a clean result from the setting being enabled. If maintainers later choose advanced setup, first disable default setup in repository settings, then add and validate the advanced workflow as a deliberate migration.

## 4. Branch and release governance

Apply the required checks and main-branch restrictions from
[`.github/BRANCH_PROTECTION.md`](BRANCH_PROTECTION.md). The CI workflow now includes separate `Browser security (chromium)`, `Browser security (firefox)` and `Browser security (webkit)` matrix checks in addition to the Python, Rust and native-keyring checks. Confirm the exact status-check
contexts after a successful workflow run; names shown by GitHub can differ from job IDs. Do not require a context until it has completed successfully and appeared on a commit.
Create a separate ruleset for `v*` tags and restrict tag creation, updates and deletion to
release maintainers.

For a single-maintainer repository, avoid an approval requirement that cannot be satisfied.
Use a genuinely independent reviewer for security-sensitive changes and record any exception
rather than treating self-approval as independent review.

## 5. Verify release provenance

The release workflow is triggered by a `v*` tag or manual workflow dispatch. It creates a
source archive and CycloneDX SBOM, then requests GitHub build-provenance attestations for
both. No release is considered verified merely because the workflow file exists.

After a trusted release workflow run completes:

1. Download `datheon-source.tar.gz` and `datheon.cdx.json` from the
   `datheon-signed-release-evidence` Actions artifact.
2. Verify each downloaded file against the repository's GitHub attestation:

   ```sh
   gh attestation verify datheon-source.tar.gz \
     --repo ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography

   gh attestation verify datheon.cdx.json \
     --repo ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography
   ```

3. Confirm the attestation's source repository, workflow identity, commit and signer
   expectations match the approved release. A successful cryptographic verification alone
   does not establish that the source was reviewed or that the code is safe.
4. Retain the artifact files, verification output, workflow run URL, tag, commit SHA and
   release approval record together.
5. If the attestation is missing, invalid, or points to an unexpected workflow/commit, stop
   distribution and investigate. Do not bypass the verification step.

The release workflow's current artifacts are Actions artifacts, not a published GitHub
Release. Operators must not assume a public release asset exists. GitHub artifact and
attestation availability may depend on repository visibility and account/organization plan.

## 6. Evidence record template

For each quarterly review and each release, record:

- Review date and responsible administrator.
- Main-branch ruleset and tag-ruleset identifiers, plus screenshots or exported evidence.
- Dependency graph, Dependabot, secret scanning and push-protection status.
- Actions default token permissions, allowed-action policy and environment protections.
- Latest successful CI run URL and exact commit SHA.
- Source/SBOM artifact names, digests and successful attestation verification output.
- Open dependency/security alerts, accepted exceptions, owners and expiry dates.
- Any unavailable GitHub feature and the approved compensating control.

## 7. Project-specific release blockers

GitHub repository settings and green CI do not satisfy independent security assurance.
Release remains blocked pending:

1. Independent ML-KEM cross-implementation validation for supported parameter sets.
2. Independent cryptographic and protocol review, including side-channel analysis.
3. Authorized external penetration testing, remediation and retesting.

Track assessor identity, signed scope, report, finding owners and retest evidence separately.
Do not place confidential assessor reports or exploit details in public repository issues.


## 8. Observed repository settings snapshot (2026-12-31)

The connected GitHub integration could read the repository ruleset collection and
the detail for ruleset `30953712` (`Intern`). It is active, targets branches,
and its only API-visible rules are `deletion` and `non_fast_forward`, with
`~ALL` included refs. It does not enforce pull requests, required reviews or
required status checks. No tag-targeting ruleset was present in the returned
repository ruleset collection.

The integration received HTTP 403 when reading
`GET /repos/OWNER/REPOSITORY/branches/main/protection`. This is an access
limitation, not proof that branch protection is absent. A repository
administrator must inspect the UI, apply the controls in this runbook and
retain evidence. Do not infer secret-scanning, push-protection, Dependabot or
CodeQL status from this ruleset snapshot; those settings were not verified by
this read.


## 9. Follow-up from live ruleset inspection (2026-12-31)

A fresh read of repository ruleset `30953712` returned the same configuration: active branch-targeting ruleset, all branches included, with only `deletion` and `non_fast_forward` rules. The returned ruleset does not itself require pull requests, approvals or CI checks. The repository ruleset collection did not return a tag-targeting ruleset.

Recommended administrator change, to be applied and tested by a repository owner:

1. Add a separate main-branch ruleset requiring changes through pull requests and blocking direct pushes, with an independent approval where the maintainer model permits it.
2. Require the exact successful CI contexts observed in GitHub for Python 3.11, Python 3.13, Rust and native keyring on Ubuntu, Windows and macOS. Confirm the final context names in the Checks UI before saving; do not guess or use stale names.
3. Add a separate `v*` tag ruleset restricting creation, update and deletion to authorized release maintainers.
4. Keep deletion and non-fast-forward protections enabled. Do not enable a broad bypass actor without a documented operational need.
5. Test the ruleset with a low-risk PR and verify that direct pushes and incomplete checks are blocked as intended.

These are recommendations, not applied settings. The available GitHub connection supports ruleset reads but not administrative ruleset writes, and the main branch-protection endpoint returned HTTP 403. No repository security setting has been changed by this review. An administrator must apply the configuration and attach evidence before the gate can be marked complete.


## 10. CI dependency-resolution incident (2027-01-01)

The first PR #33 workflow run after adding the Hypothesis property tests was
`53079209099`. The Rust job passed. The Python 3.11/3.13, Ubuntu/Windows/macOS
native-keyring and Chromium browser jobs failed during dependency installation,
before their test commands, because `hypothesis==6.184.1` was unavailable from
the package index used by GitHub Actions. The runner's available-version list
ended at `6.179.0`. The project pin has been corrected to `6.179.0`.

A fresh workflow run must complete on the corrected PR head. Verify all jobs and
record the exact run URL and commit SHA before selecting any new required status
check. Do not mark the browser check as a required gate until it has completed
successfully and appeared on a commit. This incident does not establish a defect in
the tests themselves because the affected test commands did not execute.


## 11. Cross-browser CI and runner pinning (2027-01-01)

CI run `53079685014` exposed two follow-up issues after the Hypothesis pin
correction. The Week 4 network test failed because its first socket still had
the relay's valid role-banner frame buffered; the test now consumes that frame
before asserting both peers close on malformed input. The browser job failed
because the moving `ubuntu-latest` image resolved to Ubuntu 26.04, unsupported
by the pinned Playwright 1.55.0 package. The browser job now pins Ubuntu 24.04
and runs Chromium, Firefox and WebKit as separate matrix checks.

After the next run, verify the exact check names exposed by GitHub. Do not make
these contexts required until all three have passed on a commit and the
repository administrator has confirmed the context names in the Checks UI.


## 11. Cross-browser CI and runner pinning (2027-01-01)

CI run `53079685014` exposed two follow-up issues after the Hypothesis pin
correction. The Week 4 network test failed because its first socket still had
the relay's valid role-banner frame buffered; the test now consumes that frame
before asserting both peers close on malformed input. The browser job failed
because the moving `ubuntu-latest` image resolved to Ubuntu 26.04, unsupported
by the pinned Playwright 1.55.0 package. The browser job now pins Ubuntu 24.04
and runs Chromium, Firefox and WebKit as separate matrix checks.

After the next run, verify the exact check names exposed by GitHub. Do not make
these contexts required until all three have passed on a commit and the
repository administrator has confirmed the context names in the Checks UI.
