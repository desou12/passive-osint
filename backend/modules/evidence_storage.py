import json
from pathlib import Path
from datetime import datetime, timezone

from backend.modules.hashing import calculate_sha256
from backend.modules.manifest import create_manifest
from backend.modules.chain_of_custody import create_chain_of_custody


EVIDENCE_DIR = Path(__file__).parent.parent / "evidence"


def save_evidence(domain, evidence, change_analysis=None):
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

    now = datetime.now(timezone.utc)
    timestamp = now.isoformat()

    evidence_package = {
        "domain": domain,
        "collected_at": timestamp,
        "evidence": evidence,
        "change_analysis": change_analysis or {
            "has_baseline": False,
            "previous_scan": None,
            "summary": {"added": 0, "removed": 0, "changed": 0},
            "unavailable_sources": [],
            "changes": [],
        },
    }

    safe_domain = domain.replace("/", "_").replace(":", "_")

    filename = (
        f"{safe_domain}_"
        f"{now.strftime('%Y%m%d_%H%M%S_%f')}.json"
    )

    file_path = EVIDENCE_DIR / filename

    with open(file_path, "w", encoding="utf-8") as file:
        json.dump(
            evidence_package,
            file,
            indent=4,
            ensure_ascii=False
        )

    file_hash = calculate_sha256(file_path)

    manifest_data = create_manifest(file_path, file_hash)

    chain_data = create_chain_of_custody(
        domain,
        file_path,
        file_hash,
        manifest_data["manifest_file"]
    )

    return {
        "file": str(file_path),
        "collected_at": timestamp,
        "sha256": file_hash,
        "manifest": manifest_data,
        "chain_of_custody": chain_data
    }
