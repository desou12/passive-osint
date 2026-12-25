import json
from pathlib import Path
from datetime import datetime, timezone


def create_manifest(file_path, sha256_hash):
    file_path = Path(file_path)

    manifest = {
        "evidence_file": file_path.name,
        "sha256": sha256_hash,
        "created_at": datetime.now(timezone.utc).isoformat()
    }

    manifest_path = file_path.parent / f"{file_path.stem}_manifest.json"

    with open(manifest_path, "w", encoding="utf-8") as file:
        json.dump(manifest, file, indent=4)

    return {
        "manifest_file": str(manifest_path),
        "sha256": sha256_hash
    }