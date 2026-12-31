# GitHub repository governance verification record

**Status: PARTIALLY OBSERVED / ADMIN VERIFICATION REQUIRED.** This document is not evidence that GitHub settings have been changed.

## Main branch controls

Configure a ruleset targeting the exact default branch with:

- Require pull requests; disallow direct pushes except narrowly defined emergency bypass.
- Require independent approval where team size permits; dismiss stale approvals after new commits.
- Require approval of the latest reviewable push where supported.
- Require exact successful CI contexts observed after a fully green run. Do not guess context names.
- Require CodeQL checks and verify supported-language coverage; investigate the Rust default-setup warning before declaring coverage complete.
- Require conversation resolution; block force pushes and deletion.
- Minimize bypass actors and audit bypass use.

## Tag and release controls

Create a separate ruleset for tags matching v* that restricts tag creation, update and deletion to designated release maintainers. Require protected release-environment approval where available.

## Other settings

Verify read-only default Actions token permissions; secret scanning and push protection; Dependabot alerts/security updates; CodeQL languages, branches, schedule and completed scan status; and isolation of untrusted pull-request workflows from secrets/write tokens.

## Observed evidence

Earlier ruleset read 30953712 exposed branch deletion and non-fast-forward protections, but did not show PR/review/status-check requirements; no tag-targeting ruleset was returned in that response. Main branch-protection read returned HTTP 403 to the connected integration, so absence of all protection cannot be inferred. Administrator inspection is required.

## Admin sign-off

- Administrator:
- Date/time:
- Main ruleset ID and exported configuration:
- Tag ruleset ID and exported configuration:
- Required CI contexts and successful run URL:
- CodeQL language coverage and completed scan URL:
- Secret scanning / push protection state:
- Dependabot state:
- Actions default permissions:
- Exceptions/bypass actors and rationale:
- Evidence location:
- Status: ADMIN SIGN-OFF REQUIRED