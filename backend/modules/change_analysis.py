import hashlib
import json

from backend.modules.evidence_storage import EVIDENCE_DIR


MISSING = object()


def load_latest_snapshot(domain):
    safe_domain = domain.replace("/", "_").replace(":", "_")
    prefix = f"{safe_domain}_"
    snapshots = sorted(EVIDENCE_DIR.glob(f"{prefix}*.json"), reverse=True)

    for path in snapshots:
        if path.stem.endswith(("_manifest", "_chain_of_custody")):
            continue

        try:
            snapshot_bytes = path.read_bytes()
            package = json.loads(snapshot_bytes)
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            continue

        if not isinstance(package, dict):
            continue

        if package.get("domain") == domain and isinstance(package.get("evidence"), dict):
            return {
                "file": path.name,
                "collected_at": package.get("collected_at"),
                "sha256": hashlib.sha256(snapshot_bytes).hexdigest(),
                "evidence": package["evidence"],
            }

    return None


def _source_is_unavailable(value):
    return isinstance(value, dict) and (
        value.get("status") == "error"
        or bool(value.get("error"))
        or bool(value.get("_errors"))
    )


def _value_key(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)


def _append_change(changes, field, change_type, before=MISSING, after=MISSING):
    changes.append({
        "field": field,
        "type": change_type,
        "before": None if before is MISSING else before,
        "after": None if after is MISSING else after,
    })


def _compare_values(before, after, field, changes):
    if before is MISSING:
        _append_change(changes, field, "added", after=after)
    elif after is MISSING:
        _append_change(changes, field, "removed", before=before)
    elif isinstance(before, dict) and isinstance(after, dict):
        for key in sorted(set(before) | set(after)):
            _compare_values(
                before.get(key, MISSING),
                after.get(key, MISSING),
                f"{field}.{key}" if field else key,
                changes,
            )
    elif isinstance(before, list) and isinstance(after, list):
        old_items = {_value_key(item): item for item in before}
        new_items = {_value_key(item): item for item in after}
        for key in sorted(set(old_items) - set(new_items)):
            _append_change(changes, field, "removed", before=old_items[key])
        for key in sorted(set(new_items) - set(old_items)):
            _append_change(changes, field, "added", after=new_items[key])
    elif before != after:
        _append_change(changes, field, "changed", before=before, after=after)


def compare_snapshots(previous, current_evidence):
    if previous is None:
        return {
            "has_baseline": False,
            "previous_scan": None,
            "summary": {"added": 0, "removed": 0, "changed": 0},
            "unavailable_sources": [],
            "changes": [],
        }

    previous_evidence = previous.get("evidence", {})
    changes = []
    unavailable_sources = []

    for source in sorted(set(previous_evidence) | set(current_evidence)):
        before = previous_evidence.get(source, MISSING)
        after = current_evidence.get(source, MISSING)

        if _source_is_unavailable(after):
            unavailable_sources.append({"name": source, "status": "unavailable"})
            continue
        if _source_is_unavailable(before):
            unavailable_sources.append({"name": source, "status": "recovered"})
            continue

        _compare_values(before, after, source, changes)

    return {
        "has_baseline": True,
        "previous_scan": {
            "file": previous["file"],
            "collected_at": previous.get("collected_at"),
            "sha256": previous.get("sha256"),
        },
        "summary": {
            kind: sum(change["type"] == kind for change in changes)
            for kind in ("added", "removed", "changed")
        },
        "unavailable_sources": unavailable_sources,
        "changes": changes,
    }
