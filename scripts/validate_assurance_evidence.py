#!/usr/bin/env python3
"""Fail-closed validation for Datheon external assurance evidence records."""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import date
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

ALLOWED_STATUSES = {
    "ADMIN_REQUIRED", "NOT_COMMISSIONED", "NOT_AUTHORIZED",
    "NOT_IMPLEMENTED", "NOT_DEPLOYED", "BLOCKED", "IN_PROGRESS", "PASS",
}
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
DATE_RE = re.compile(r"^\\d{4}-\\d{2}-\\d{2}$")


def valid_date(value: Any) -> bool:
    if not isinstance(value, str) or not DATE_RE.fullmatch(value):
        return False
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


def valid_evidence_url(value: Any) -> bool:
    if not isinstance(value, str) or any(char.isspace() for char in value):
        return False
    try:
        parsed = urlsplit(value)
        return (
            parsed.scheme == "https"
            and bool(parsed.hostname)
            and parsed.username is None
            and parsed.password is None
        )
    except ValueError:
        return False


def validate_register(data: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["register must be a JSON object"]
    if type(data.get("schema_version")) is not int or data["schema_version"] != 1:
        errors.append("schema_version must equal integer 1")
    if not valid_date(data.get("updated_at")):
        errors.append("updated_at must be a valid YYYY-MM-DD date")
    items = data.get("items")
    if not isinstance(items, list) or not items:
        return errors + ["items must be a non-empty array"]

    seen: set[str] = set()
    for index, item in enumerate(items):
        prefix = f"items[{index}]"
        if not isinstance(item, dict):
            errors.append(f"{prefix} must be an object")
            continue
        item_id = item.get("id")
        if not isinstance(item_id, str) or not item_id.strip():
            errors.append(f"{prefix}.id must be a non-empty string")
        elif item_id in seen:
            errors.append(f"{prefix}.id is duplicated: {item_id}")
        else:
            seen.add(item_id)

        status = item.get("status")
        if not isinstance(status, str) or status not in ALLOWED_STATUSES:
            errors.append(f"{prefix}.status is not an allowed status")
            continue
        required = item.get("required_evidence")
        if not isinstance(required, list) or not required or not all(
            isinstance(value, str) and value.strip() for value in required
        ):
            errors.append(f"{prefix}.required_evidence must contain non-empty descriptions")

        urls = item.get("evidence_urls")
        if not isinstance(urls, list) or any(not valid_evidence_url(url) for url in urls):
            errors.append(f"{prefix}.evidence_urls must be an array of valid HTTPS URLs")

        if status == "PASS":
            for field in ("owner", "verifier", "completed_at", "reviewed_commit"):
                if not isinstance(item.get(field), str) or not item[field].strip():
                    errors.append(f"{prefix}: PASS requires {field}")
            if not valid_date(item.get("completed_at")):
                errors.append(f"{prefix}.completed_at must be a valid YYYY-MM-DD date")
            if isinstance(item.get("reviewed_commit"), str) and not COMMIT_RE.fullmatch(
                item["reviewed_commit"]
            ):
                errors.append(f"{prefix}.reviewed_commit must be a 40-character lowercase commit SHA")
            if not urls:
                errors.append(f"{prefix}: PASS requires at least one evidence URL")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--file",
        type=Path,
        default=Path("security/assurance/evidence-register.json"),
        help="path to the assurance evidence register",
    )
    args = parser.parse_args()
    try:
        data = json.loads(args.file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: cannot read evidence register: {exc}", file=sys.stderr)
        return 2
    errors = validate_register(data)
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print(f"Evidence register valid: {len(data['items'])} work packages; no unsupported PASS claims.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
