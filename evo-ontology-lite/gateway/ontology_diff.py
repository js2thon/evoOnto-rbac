# SPDX-License-Identifier: Apache-2.0
"""Pure-stdlib ontology version diff engine mirroring server/ontologyDiff.ts."""

from __future__ import annotations

import json
from typing import Any

from .reasoning_engine import check_consistency

_FAMILIES = ("terms", "mappings", "relations", "constraints", "evidence")


def _stable_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _diff_family(
    before_list: list[dict[str, Any]],
    after_list: list[dict[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    before_by_id = {str(x.get("id") or "").strip(): x for x in before_list if x.get("id")}
    after_by_id = {str(x.get("id") or "").strip(): x for x in after_list if x.get("id")}

    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    modified: list[dict[str, Any]] = []

    for rid, after in after_by_id.items():
        if rid not in before_by_id:
            added.append(after)
            continue
        before = before_by_id[rid]
        keys = set(before.keys()) | set(after.keys())
        changed = sorted(k for k in keys if _stable_json(before.get(k)) != _stable_json(after.get(k)))
        if changed:
            modified.append(
                {
                    "id": rid,
                    "changedFields": changed,
                    "before": before,
                    "after": after,
                }
            )

    for rid, before in before_by_id.items():
        if rid not in after_by_id:
            removed.append(before)

    return {"added": added, "removed": removed, "modified": modified}


def diff_ontology_versions(
    base_version: str,
    base_records: dict[str, list[dict[str, Any]]],
    target_version: str,
    target_records: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    families: dict[str, dict[str, list[dict[str, Any]]]] = {}
    by_family: dict[str, dict[str, int]] = {}
    total_added = 0
    total_removed = 0
    total_modified = 0

    for fam in _FAMILIES:
        d = _diff_family(base_records.get(fam) or [], target_records.get(fam) or [])
        families[fam] = d
        by_family[fam] = {
            "added": len(d["added"]),
            "removed": len(d["removed"]),
            "modified": len(d["modified"]),
        }
        total_added += len(d["added"])
        total_removed += len(d["removed"])
        total_modified += len(d["modified"])

    base_sum = check_consistency(base_records)["summary"]
    tgt_sum = check_consistency(target_records)["summary"]

    return {
        "baseVersion": base_version,
        "targetVersion": target_version,
        "families": families,
        "summary": {
            "added": total_added,
            "removed": total_removed,
            "modified": total_modified,
            "totalChanges": total_added + total_removed + total_modified,
            "byFamily": by_family,
        },
        "consistencyDelta": {
            "baseErrors": base_sum["errors"],
            "targetErrors": tgt_sum["errors"],
            "errorDelta": tgt_sum["errors"] - base_sum["errors"],
            "baseWarnings": base_sum["warnings"],
            "targetWarnings": tgt_sum["warnings"],
            "warningDelta": tgt_sum["warnings"] - base_sum["warnings"],
        },
    }
