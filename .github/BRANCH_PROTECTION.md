# GitHub repository governance baseline

This document describes the recommended GitHub-side controls for the Datheon repository.
It is an operator checklist, not evidence that these settings are already active.

## Main branch protection

In **Settings → Rules → Rulesets** (preferred) or **Settings → Branches → Branch protection
rules**, target the exact branch `main` and enable:

1. Require a pull request before merging. For a multi-maintainer team, require at least one
   approval from someone other than the author. If the repository is maintained by one person,
   do not create an unfulfillable approval rule; use an independent reviewer for security-
   sensitive changes and document any exception.
2. Require status checks to pass before merging, selecting the current CI job checks:
   - `test (3.11)`
   - `test (3.13)`
   - `rust`
   - `Native keyring (ubuntu-latest)`
   - `Native keyring (windows-latest)`
   - `Native keyring (macos-latest)`
   - `Browser security (chromium)`, `Browser security (firefox)` and `Browser security (webkit)` (after each matrix job has completed successfully and GitHub exposes these exact contexts)
3. Require branches to be up to date before merging (strict status checks).
4. Require conversation resolution before merging.
5. Block force pushes and deletion of `main`.
6. Do not allow bypass by default. If emergency administrators can bypass, limit that
   permission and audit each bypass.
7. Consider requiring signed commits if every contributor can reliably sign commits.

Check the exact status-check names offered by GitHub after the current workflow has completed;
GitHub may display check names differently from workflow job names. Do not select a check
that is not produced by the current workflow.

## Release tag protection

Create a tag ruleset targeting `v*`:

- Restrict tag creation, update and deletion to release maintainers.
- Block tag updates and deletion after publication.
- Require release notes and verify provenance attestations before announcing an artifact.
- Run the tagged-release workflow on a test tag first; confirm both attestations can be
  verified before treating the workflow as an operational control.

## Actions and dependency hygiene

- Keep workflow permissions least-privilege and pin third-party actions to full commit SHAs.
- Review Dependabot PRs; do not auto-merge cryptographic, build-toolchain or CI action updates
  without tests and human review.
- Keep dependency audit failures blocking. Record any accepted exception with owner, rationale,
  compensating control and expiry date.
- Restrict repository Actions secrets to the workflows and environments that need them.
- Use protected GitHub Environments for any future deployment or release-publishing secrets.

## Evidence and cadence

- Review the latest successful CI run for the exact commit being merged.
- Review dependency alerts and Dependabot PRs weekly.
- Review access, rulesets, Actions permissions and release credentials quarterly and after
  maintainer changes.
- Retain release SBOMs, source archives, provenance attestations and assessment reports with
  the release record.
- Record external ML-KEM validation, cryptographic review and penetration-test reports as
  separate release gates; CI does not satisfy them.

## Current known limitation

The repository branch metadata inspected on 2026-12-31 showed no required status-check
contexts configured for `main`. An API read of the detailed branch-protection endpoint was
not available to the connected GitHub integration. An administrator must verify and apply
the settings above in GitHub's repository UI. No change to branch-protection settings is
claimed by this commit.
