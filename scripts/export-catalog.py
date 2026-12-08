#!/usr/bin/env python3
"""
Export KiddoGate's built-in domain signatures from kiddogate/catalog.py into a clean,
domain-only catalog.json suitable for hosting on GitHub for automatic router rule updates.
"""
import datetime
import json
import os
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
sys.path.insert(0, os.path.join(REPO_ROOT, "src", "opnsense", "scripts", "OPNsense", "KiddoGate"))

from kiddogate.catalog import BUILTIN_CATEGORIES, BUILTIN_SERVICES  # noqa: E402


def main() -> None:
    payload = {
        "version": "3.0.0",
        "updated_at": datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "services": {
            k: sorted(set(d.strip().lower() for d in v.get("domains", []) if d and d.strip()))
            for k, v in sorted(BUILTIN_SERVICES.items())
        },
        "categories": {
            k: sorted(set(d.strip().lower() for d in v if d and d.strip()))
            for k, v in sorted(BUILTIN_CATEGORIES.items())
        }
    }
    out_path = os.path.join(REPO_ROOT, "catalog.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")
    print(f"Wrote {out_path} ({len(payload['services'])} services, {len(payload['categories'])} categories)")


if __name__ == "__main__":
    main()
