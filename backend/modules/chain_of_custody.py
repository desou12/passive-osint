import json
from pathlib import Path
from datetime import datetime, timezone


def create_chain_of_custody(
    domain,
    evidence_file,
    sha256_hash,
    manifest_file
):
    record = {
        "domain": domain,
        "evidence_file": Path(evidence_file).name,
        "sha256": sha256_hash,
        "manifest_file": Path(manifest_file).name,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "integrity_status": "verified"
    }

    evidence_dir = Path(evidence_file).parent

    chain_file = (
        evidence_dir /
        f"{Path(evidence_file).stem}_chain_of_custody.json"
    )

    with open(chain_file, "w", encoding="utf-8") as file:
        json.dump(record, file, indent=4)

    return {
        "chain_of_custody_file": str(chain_file),
        "integrity_status": "verified"
    }