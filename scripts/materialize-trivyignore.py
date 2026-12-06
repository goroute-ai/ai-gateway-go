#!/usr/bin/env python3
"""Materialize non-expired Trivy ignore entries from .github/security-exceptions.yml."""

import datetime
import pathlib
import re
import sys


def main() -> int:
    exceptions_path = pathlib.Path(".github/security-exceptions.yml")
    output_path = pathlib.Path(".trivyignore")

    if not exceptions_path.exists():
        output_path.write_text("", encoding="utf-8")
        return 0

    entries: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for line in exceptions_path.read_text(encoding="utf-8").splitlines():
        id_match = re.match(r"\s*-\s+id:\s*(\S+)", line)
        if id_match:
            if current:
                entries.append(current)
            current = {"id": id_match.group(1)}
            continue
        expires_match = re.match(r"\s+expires:\s*(\d{4}-\d{2}-\d{2})", line)
        if expires_match and current:
            current["expires"] = expires_match.group(1)
    if current:
        entries.append(current)

    today = datetime.date.today()
    ignore: list[str] = []
    expired: list[tuple[str, str]] = []
    for entry in entries:
        vuln_id = entry.get("id", "<unknown>")
        expires = entry.get("expires")
        if not expires:
            print(f"security exception {vuln_id} is missing expires", file=sys.stderr)
            return 1
        expiry = datetime.date.fromisoformat(expires)
        if expiry < today:
            expired.append((vuln_id, expires))
            continue
        ignore.append(vuln_id)

    if expired:
        for vuln_id, expires in expired:
            print(f"security exception {vuln_id} expired on {expires}", file=sys.stderr)
        return 1

    output_path.write_text(
        "\n".join(ignore) + ("\n" if ignore else ""),
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
