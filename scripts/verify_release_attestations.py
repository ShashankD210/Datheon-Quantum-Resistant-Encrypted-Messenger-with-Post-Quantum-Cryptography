#!/usr/bin/env python3
"""Fail-closed verification of Datheon release artifact attestations."""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Callable, Sequence

_REPOSITORY = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def verify_artifacts(
    repository: str,
    artifacts: Sequence[Path],
    *,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    gh_path: str | None = None,
) -> int:
    """Verify each artifact with GitHub CLI; return non-zero on any failure."""
    if not _REPOSITORY.fullmatch(repository):
        print("ERROR: repository must be in OWNER/REPOSITORY form.", file=sys.stderr)
        return 2

    executable = gh_path or shutil.which("gh")
    if not executable:
        print("ERROR: GitHub CLI (gh) is required.", file=sys.stderr)
        return 2

    if not artifacts:
        print("ERROR: at least one artifact is required.", file=sys.stderr)
        return 2

    for artifact in artifacts:
        path = Path(artifact)
        if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
            print(f"ERROR: artifact is missing, empty, or not a regular file: {path}", file=sys.stderr)
            return 2

        command = [
            executable,
            "attestation",
            "verify",
            str(path),
            "--repo",
            repository,
        ]
        print(f"Verifying attestation: {path.name}")
        try:
            completed = runner(command, check=False)
        except OSError as exc:
            print(f"ERROR: could not execute GitHub CLI: {exc}", file=sys.stderr)
            return 2
        if completed.returncode != 0:
            print(f"ERROR: attestation verification failed for {path.name}.", file=sys.stderr)
            return completed.returncode or 1

    print(f"PASS: verified {len(artifacts)} artifact attestation(s) for {repository}.")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify release archive and SBOM provenance attestations."
    )
    parser.add_argument("--repo", required=True, help="GitHub OWNER/REPOSITORY")
    parser.add_argument("--source-archive", required=True, type=Path)
    parser.add_argument("--sbom", required=True, type=Path)
    args = parser.parse_args(argv)
    return verify_artifacts(args.repo, [args.source_archive, args.sbom])


if __name__ == "__main__":
    raise SystemExit(main())
