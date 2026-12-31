#!/usr/bin/env python3
"""Strict SemVer validation for Datheon release tags."""

from __future__ import annotations

import re
import sys

# SemVer 2.0.0: numeric core and prerelease identifiers reject leading zeroes;
# build identifiers are opaque and may contain numeric leading zeroes.
_IDENTIFIER = r"(?:0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)"
_PATTERN = re.compile(
    rf"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    rf"(?:-({_IDENTIFIER}(?:\.{_IDENTIFIER})*))?"
    rf"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)


def is_valid_release_tag(tag: str) -> bool:
    """Return whether tag is a valid v-prefixed SemVer 2.0.0 version."""
    return bool(_PATTERN.fullmatch(tag))


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1 or not is_valid_release_tag(args[0]):
        print("ERROR: release tag must be v-prefixed SemVer 2.0.0.", file=sys.stderr)
        return 1
    print(f"Validated release tag: {args[0]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
