from datetime import datetime, timezone
import hashlib
import uuid

from backend.modules.evidence_storage import EVIDENCE_DIR


MAX_CAPTURE_BYTES = 2 * 1024 * 1024


def save_web_capture(response, requested_url, body):
    content_type = response.headers.get("Content-Type", "")
    media_type = content_type.split(";", 1)[0].strip().lower()
    captured_at = datetime.now(timezone.utc).isoformat()

    metadata = {
        "status": "captured",
        "requested_url": requested_url,
        "final_url": response.url,
        "status_code": response.status_code,
        "content_type": content_type,
        "captured_at": captured_at,
    }

    if len(body) > MAX_CAPTURE_BYTES:
        return {**metadata, "status": "too_large", "size_limit_bytes": MAX_CAPTURE_BYTES}

    extension = ".html" if media_type in {"text/html", "application/xhtml+xml"} else ".bin"
    filename = f"capture_{uuid.uuid4().hex}{extension}"
    capture_path = EVIDENCE_DIR / filename

    try:
        EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
        capture_path.write_bytes(body)
    except OSError:
        try:
            capture_path.unlink(missing_ok=True)
        except OSError:
            pass
        return {**metadata, "status": "error", "message": "Unable to save web capture."}

    return {
        **metadata,
        "filename": filename,
        "size_bytes": len(body),
        "sha256": hashlib.sha256(body).hexdigest(),
    }
