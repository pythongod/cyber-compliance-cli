#!/usr/bin/env python3
from __future__ import annotations

import re
import sys
from pathlib import Path

if len(sys.argv) != 2:
    print("Usage: scripts/bump_version.py <new-version>")
    raise SystemExit(1)

new_version = sys.argv[1].strip()
if not re.match(r"^\d+\.\d+\.\d+$", new_version):
    print("Version must match X.Y.Z")
    raise SystemExit(1)

pyproject = Path("pyproject.toml")
text = pyproject.read_text(encoding="utf-8")
text2 = re.sub(r'version = "[0-9]+\.[0-9]+\.[0-9]+"', f'version = "{new_version}"', text, count=1)
if text == text2:
    print("No version field updated")
    raise SystemExit(1)
pyproject.write_text(text2, encoding="utf-8")

init_py = Path("cyber_compliance_cli/__init__.py")
if init_py.exists():
    init_text = init_py.read_text(encoding="utf-8")
    init_updated = re.sub(
        r'__version__\s*=\s*"[0-9]+\.[0-9]+\.[0-9]+"',
        f'__version__ = "{new_version}"',
        init_text,
        count=1,
    )
    if init_updated == init_text:
        print("Warning: __version__ not updated in cyber_compliance_cli/__init__.py")
    else:
        init_py.write_text(init_updated, encoding="utf-8")

changelog = Path("CHANGELOG.md")
if not changelog.exists():
    changelog.write_text("# Changelog\n\n", encoding="utf-8")

old = changelog.read_text(encoding="utf-8")
entry = f"## v{new_version}\n\n- TODO: summarize release changes\n\n"
if f"## v{new_version}" not in old:
    # Keep newest entry near the top (after title).
    if old.startswith("#"):
        lines = old.splitlines(keepends=True)
        insert_at = 1
        while insert_at < len(lines) and lines[insert_at].strip() == "":
            insert_at += 1
        updated = "".join(lines[:insert_at]) + "\n" + entry + "".join(lines[insert_at:])
        changelog.write_text(updated, encoding="utf-8")
    else:
        changelog.write_text(entry + old, encoding="utf-8")

print(f"Bumped to {new_version}")
