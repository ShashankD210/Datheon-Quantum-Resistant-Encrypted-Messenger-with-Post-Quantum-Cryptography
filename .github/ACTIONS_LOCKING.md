# GitHub Actions dependency-locking runbook

## Current state

The repository's workflows currently pin external actions directly to full commit
SHAs. CI also runs `scripts/validate_workflow_security.py`, which checks direct
`uses:` references and requires an explicit top-level `contents: read` permission
declaration.

This is an interim guard. It does **not** resolve transitive dependencies, verify
upstream repository identity, or lock container images. No generated
`.github/workflows/actions.lock` is currently committed, and no transitive lockfile
coverage is claimed.

## Recommended migration

GitHub's `gh actions-lock` extension generates the machine-managed
`.github/workflows/actions.lock` file. Do not hand-write or hand-edit this file.

1. Use a trusted, up-to-date GitHub CLI installation authenticated to this repository.
2. Review every workflow `uses:` reference and confirm the intended upstream action
   and release. A lockfile faithfully pins the selected dependency; it does not prove
   that dependency is benign.
3. Install the extension:

   ```sh
   gh extension install github/gh-actions-lock
   ```

4. From the repository root, generate the lockfile:

   ```sh
   gh actions-lock
   ```

5. Review the generated `.github/workflows/actions.lock` diff. Investigate every
   changed commit, owner ID and repository ID. Confirm no unexpected dependency or
   source repository change was introduced.
6. Run the online verification:

   ```sh
   gh actions-lock --verify
   ```

7. Commit the generated lockfile with the workflow changes. Keep Dependabot's
   GitHub Actions ecosystem updates enabled and review lockfile changes as code.
8. Add the lockfile verification command as a required CI check after the first
   lockfile has been generated and verified on a dedicated PR. Only then consider
   enabling GitHub's administrator-controlled **Require lockfile** policy.

## Important limitations and controls

- Lockfiles cover direct and transitive action dependencies for onboarded workflows.
  They do not lock dependencies of externally called reusable workflows; those
  repositories need their own lockfiles. Pin reusable workflow calls to full SHAs.
- Local `./...` actions are not followed by the extension. Review their own
  dependencies; migrate them to same-repository `$/...` references only after
  reviewing the semantics, or use the extension's documented ignore option with
  an explicit risk acceptance.
- Container images and other build inputs are separate supply-chain inputs. Pin
  container images by digest and review runner-image assumptions separately.
- Do not enable a repository-wide Require lockfile policy until every targeted
  workflow is onboarded and `gh actions-lock --verify` succeeds. Otherwise GitHub
  can block workflows that have not yet been migrated.
- The direct-SHA validator remains useful as a lightweight regression guard, but
  it is not a substitute for the generated lockfile or a review of dependency
  source and behavior.

## Why this is not marked complete

The repository editing integration can commit files but cannot run the authenticated
GitHub CLI extension in a checked-out repository environment. Generating the
machine-managed lockfile without resolving and verifying actual upstream commits
and repository identities would require inventing security-critical metadata.
Therefore this runbook prepares the migration, but the lockfile generation,
online verification, CI enforcement and administrator policy activation remain
maintainer actions.
