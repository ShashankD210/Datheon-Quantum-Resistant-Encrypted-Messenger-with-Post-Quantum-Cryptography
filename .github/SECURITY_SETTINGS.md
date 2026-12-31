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

The current CI workflow requests `contents: read` at workflow scope. The release workflow
requests `id-token: write` and `attestations: write` only in its build/attest job because
those permissions are needed for GitHub artifact provenance. Do not grant write permissions
to ordinary test jobs without a documented requirement.

## 3. Code scanning

GitHub's repository **default CodeQL setup** is the single owner of code scanning for this project. Do not add or enable an advanced CodeQL workflow while default setup is enabled: GitHub rejects SARIF uploads from advanced configurations in that state. A previous custom workflow was removed after its analysis failed with that exact configuration error. Verify default setup in **Settings → Code security and analysis → Code scanning**: supported languages, query suite, branch coverage, schedule and alert status. Confirm completed scans and triage all alerts; do not infer a clean result from the setting being enabled. If maintainers later choose advanced setup, first disable default setup in repository settings, then add and validate the advanced workflow as a deliberate migration.

## 4. Branch and release governance

Apply the required checks and main-branch restrictions from
[`.github/BRANCH_PROTECTION.md`](BRANCH_PROTECTION.md). Confirm the exact status-check
contexts after a successful workflow run; names shown by GitHub can differ from job IDs.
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

## 10. Main branch API cross-check after PR #31 (2026-12-31)

After PR #31 merged, a fresh read of the main branch endpoint returned main at `b416f22052fc4ee52148673f44ad825649277b57`. The branch response included `protected: true`, but its embedded protection summary reported `enabled: false`, with required-status-check enforcement `off` and no contexts. A direct read of `/branches/main/protection` returned HTTP 403 to the connected integration. Because these signals are inconsistent and the detailed endpoint is inaccessible, this integration cannot certify the effective branch protection state. Treat required PR, review and status-check enforcement as UNVERIFIED until a repository administrator checks the GitHub Settings UI and records the actual ruleset/branch-protection evidence.

A repository query returned no open pull requests after PR #31 merged. The merge does not itself establish that the main-branch protections are configured. Keep the governance release gate open until the administrator verifies (1) PR-only changes/direct-push restriction, (2) required successful CI contexts from a completed current workflow, (3) appropriate independent review, (4) force-push/deletion restrictions, and (5) a separate `v*` tag ruleset.

The merge-triggered main CI run `52955940615` was in progress at the time of this snapshot. Do not configure required status checks from this partial run; confirm exact check names after a successful complete run.
## 11. Ruleset detail and PR #32 validation snapshot (2026-12-31)

A fresh read of repository rulesets returned one active ruleset: `Intern` (ID `30953712`), target `branch`, include pattern `~ALL`, with only `deletion` and `non_fast_forward` rules. No required-pull-request, required-status-check or required-review rule was present in this ruleset. No tag-targeting ruleset appeared in the returned collection. This is a direct observation of the returned ruleset configuration; it does not resolve the HTTP 403 limitation on the dedicated branch-protection endpoint or prove that no other organization-level policy exists.

Administrator action: amend or replace the ruleset so that `main` requires pull requests, selected successful CI status checks, and independent review where practical; retain deletion/non-fast-forward protections; create a separate `v*` tag ruleset restricting tag creation/update/deletion to authorized release maintainers. Confirm exact check context names from completed workflow runs before enforcing them. Test with a low-risk PR. Record the ruleset IDs, rules and enforcement state in this file only after an administrator verifies them.

PR #32 at head `ef3e66681aca757c39264ce7ae93c593752b7fc1` is 3 commits ahead and 0 behind main, with GitHub reporting mergeable and no conflict. CI run `52956084476`: Python 3.11, Python 3.13, Windows keyring and Ubuntu keyring passed; Rust was in progress and macOS keyring queued. CodeQL run `52956081200`: Actions, Python and JavaScript/TypeScript passed; Rust was in progress. Do not mark PR validation complete or merge until Rust and macOS jobs and all remaining required checks complete successfully.

Main CI run `52955940615`: Python 3.11, Python 3.13 and Windows/macOS/Ubuntu keyring jobs passed; Rust was still in progress. Required status checks should not be selected based on this incomplete run.