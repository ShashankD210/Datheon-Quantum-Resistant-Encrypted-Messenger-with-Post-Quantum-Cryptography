#!/usr/bin/env python3
"""Fail-closed checks for GitHub Actions workflow supply-chain hygiene.

This deliberately uses a small, conservative parser for the workflow constructs
used in this repository. It validates direct action references, not transitive
dependencies or upstream repository ownership.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ACTION_REF = re.compile(
    r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@([0-9a-f]{40})$"
)
USES_LINE = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)")
PERMISSION_ENTRY = re.compile(r"^\s{2}([A-Za-z0-9_-]+):\s*(read|write|none)\s*(?:#.*)?$")
TOP_LEVEL_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*:")


def has_top_level_read_permissions(lines: list[str]) -> bool:
    """Require contents: read and reject any top-level write permission.

    This intentionally accepts only the simple mapping syntax used by this
    repository. Unknown or inline permission syntax fails closed.
    """
    for index, line in enumerate(lines):
        if line.strip() != "permissions:" or line[:1].isspace():
            continue
        entries: dict[str, str] = {}
        for following in lines[index + 1 :]:
            if not following.strip() or following.lstrip().startswith("#"):
                continue
            if TOP_LEVEL_KEY.match(following):
                break
            match = PERMISSION_ENTRY.fullmatch(following)
            if not match:
                return False
            entries[match.group(1)] = match.group(2)
        return entries.get("contents") == "read" and all(
            value != "write" for value in entries.values()
        )


def validate_workflow(path: Path) -> list[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    errors: list[str] = []
    if not has_top_level_read_permissions(lines):
        errors.append(f"{path}: require top-level permissions with contents: read")

    action_count = 0
    for line_number, line in enumerate(lines, start=1):
        match = USES_LINE.match(line)
        if not match:
            continue
        reference = match.group(1)
        if reference.startswith("./"):
            continue
        action_count += 1
        if not ACTION_REF.fullmatch(reference):
            errors.append(
                f"{path}:{line_number}: action reference must use a full "
                f"40-character lowercase commit SHA: {reference}"
            )
    if action_count == 0:
        errors.append(f"{path}: no external pinned action references found")
    return errors


def validate_directory(directory: Path) -> list[str]:
    workflows = sorted(
        path for pattern in ("*.yml", "*.yaml") for path in directory.rglob(pattern)
    )
    if not workflows:
        return [f"{directory}: no workflow YAML files found"]
    errors: list[str] = []
    for workflow in workflows:
        errors.extend(validate_workflow(workflow))
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--directory",
        type=Path,
        default=Path(__file__).resolve().parents[1] / ".github" / "workflows",
        help="directory containing GitHub Actions workflow YAML files",
    )
    args = parser.parse_args()
    errors = validate_directory(args.directory)
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print(f"Workflow security policy valid: all workflow files use pinned direct actions and explicit read permissions.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
