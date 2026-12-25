#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Push exported Dataphin / IAM JSON permission policies to Auto Ontology."""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Sync Dataphin data-permission JSON policies into POST /api/data-permissions/sync"
    )
    parser.add_argument("policy_file", type=Path, help="Path to JSON file (list of policy items or {items: [...]})")
    parser.add_argument(
        "--base-url",
        default=os.environ.get("AUTO_ONTOLOGY_URL", "http://127.0.0.1:3000"),
        help="Auto Ontology frontend base URL (default: http://127.0.0.1:3000)",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("AUTO_ONTOLOGY_ADMIN_TOKEN", ""),
        help="Admin API token (x-api-key / Bearer). Prefer AUTO_ONTOLOGY_ADMIN_TOKEN env var.",
    )
    parser.add_argument(
        "--replace-all",
        action="store_true",
        help="Replace all existing policies atomically instead of upserting.",
    )
    args = parser.parse_args()

    if not args.token:
        print("ERROR: Set AUTO_ONTOLOGY_ADMIN_TOKEN or pass --token", file=sys.stderr)
        return 1

    raw = json.loads(args.policy_file.read_text(encoding="utf-8"))
    items = raw if isinstance(raw, list) else raw.get("items", [])
    if not isinstance(items, list):
        print("ERROR: Policy JSON must be a list or an object containing an 'items' list.", file=sys.stderr)
        return 1

    url = f"{args.base_url.rstrip('/')}/api/data-permissions/sync"
    payload = json.dumps({"items": items, "replace_all": args.replace_all}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "x-api-key": args.token,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = resp.read().decode("utf-8")
            print(body)
            return 0
    except urllib.error.HTTPError as exc:
        print(f"Sync failed: HTTP {exc.code} — {exc.read().decode('utf-8', errors='replace')}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
