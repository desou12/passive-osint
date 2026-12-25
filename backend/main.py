
from pathlib import Path
import hashlib
import os
import re

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from backend.modules.dns_lookup import get_dns_records
from backend.modules.rdap import get_rdap_data
from backend.modules.http_headers import get_http_headers
from backend.modules.waf_detection import detect_waf
from backend.modules.subdomains import get_subdomains
from backend.modules.change_analysis import load_latest_snapshot, compare_snapshots
from backend.modules.evidence_storage import EVIDENCE_DIR, save_evidence
from backend.modules.pdf_report import generate_pdf_report


def safe_collect(module_function, domain):
    try:
        return module_function(domain)
    except Exception as e:
        return {
            "status": "error",
            "message": str(e)
        }



app = FastAPI(title="Passive OSINT Evidence Generator")

DEFAULT_ALLOWED_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]

allowed_origins = [
    origin.strip().rstrip("/")
    for origin in os.getenv("ALLOWED_ORIGINS", ",".join(DEFAULT_ALLOWED_ORIGINS)).split(",")
    if origin.strip()
]

allowed_origin_regex = os.getenv("ALLOWED_ORIGIN_REGEX") or None

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_origin_regex=allowed_origin_regex,
    allow_credentials="*" not in allowed_origins,
    allow_methods=["*"],
    allow_headers=["*"],
)

REPORTS_DIR = Path(__file__).resolve().parent / "reports"
WEB_CAPTURE_FILENAME = re.compile(r"^capture_[0-9a-f]{32}\.(?:html|bin)$")


@app.get("/")
def home():
    return {
        "project": "Passive OSINT Evidence Generator",
        "status": "running",
    }


@app.get("/analyze")
def analyze(domain: str):

    domain = domain.strip().lower().rstrip(".")

    domain_pattern = (
        r"^(?=.{1,253}$)"
        r"(?:[a-zA-Z0-9]"
        r"(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
        r"[a-zA-Z]{2,63}$"
    )

    if not re.fullmatch(domain_pattern, domain):
        raise HTTPException(
            status_code=400,
            detail="Invalid domain name. Enter a valid domain like example.com."
        )

    
    dns_records = safe_collect(get_dns_records, domain)
    rdap_data = safe_collect(get_rdap_data, domain)
    http_data = safe_collect(get_http_headers, domain)
    waf_data = safe_collect(detect_waf, domain)
    subdomain_data = safe_collect(get_subdomains, domain)


    

    evidence = {
        "dns_records": dns_records,
        "rdap": rdap_data,
        "http_headers": http_data,
        "waf_detection": waf_data,
        "subdomains": subdomain_data,
    }

    previous_snapshot = load_latest_snapshot(domain)
    change_analysis = compare_snapshots(previous_snapshot, evidence)
    storage = save_evidence(domain, evidence, change_analysis)

    report = generate_pdf_report(
        domain,
        evidence,
        storage,
        change_analysis,
    )

    return {
        "domain": domain,
        "evidence": evidence,
        "change_analysis": change_analysis,
        "storage": storage,
        "report": report,
    }


@app.get("/download-report")
def download_report(path: str):

    report_path = Path(path).resolve()
    reports_dir = REPORTS_DIR.resolve()

    try:
        report_path.relative_to(reports_dir)
    except ValueError:
        raise HTTPException(
            status_code=403,
            detail="Invalid report path",
        )

    if (
        not report_path.is_file()
        or report_path.suffix.lower() != ".pdf"
    ):
        raise HTTPException(
            status_code=404,
            detail="PDF report not found",
        )

    return FileResponse(
        path=str(report_path),
        media_type="application/pdf",
        filename=report_path.name,
    )


@app.get("/download-evidence")
def download_evidence(filename: str):
    evidence_dir = EVIDENCE_DIR.resolve()

    if Path(filename).name != filename:
        raise HTTPException(
            status_code=403,
            detail="Invalid evidence filename",
        )

    evidence_path = (evidence_dir / filename).resolve()

    try:
        evidence_path.relative_to(evidence_dir)
    except ValueError:
        raise HTTPException(
            status_code=403,
            detail="Invalid evidence filename",
        )

    if (
        not evidence_path.is_file()
        or evidence_path.suffix.lower() != ".json"
        or evidence_path.stem.endswith(("_manifest", "_chain_of_custody"))
    ):
        raise HTTPException(
            status_code=404,
            detail="Evidence JSON file not found",
        )

    return FileResponse(
        path=str(evidence_path),
        media_type="application/json",
        filename=evidence_path.name,
    )


@app.get("/download-web-capture")
def download_web_capture(filename: str):
    evidence_dir = EVIDENCE_DIR.resolve()

    if not WEB_CAPTURE_FILENAME.fullmatch(filename):
        raise HTTPException(status_code=403, detail="Invalid web capture filename")

    capture_path = (evidence_dir / filename).resolve()
    try:
        capture_path.relative_to(evidence_dir)
    except ValueError:
        raise HTTPException(status_code=403, detail="Invalid web capture filename")

    if not capture_path.is_file():
        raise HTTPException(status_code=404, detail="Web capture not found")

    media_type = "text/html" if capture_path.suffix == ".html" else "application/octet-stream"
    return FileResponse(
        path=str(capture_path),
        media_type=media_type,
        filename=capture_path.name,
    )


@app.get("/verify-web-capture")
def verify_web_capture(filename: str, expected_sha256: str):
    evidence_dir = EVIDENCE_DIR.resolve()

    if not WEB_CAPTURE_FILENAME.fullmatch(filename):
        raise HTTPException(status_code=403, detail="Invalid web capture filename")
    if not re.fullmatch(r"[a-fA-F0-9]{64}", expected_sha256):
        raise HTTPException(status_code=400, detail="Invalid SHA-256 hash")

    capture_path = (evidence_dir / filename).resolve()
    try:
        capture_path.relative_to(evidence_dir)
    except ValueError:
        raise HTTPException(status_code=403, detail="Invalid web capture filename")

    if not capture_path.is_file():
        raise HTTPException(status_code=404, detail="Web capture not found")

    actual_sha256 = hashlib.sha256(capture_path.read_bytes()).hexdigest()
    verified = actual_sha256 == expected_sha256.lower()
    return {
        "file": capture_path.name,
        "expected_sha256": expected_sha256,
        "actual_sha256": actual_sha256,
        "integrity_status": "verified" if verified else "mismatch",
        "verified": verified,
    }


@app.get("/verify-evidence")
def verify_evidence(path: str, expected_sha256: str):

    evidence_path = Path(path).resolve()
    evidence_dir = (
        Path(__file__).resolve().parent / "evidence"
    ).resolve()

    try:
        evidence_path.relative_to(evidence_dir)
    except ValueError:
        raise HTTPException(
            status_code=403,
            detail="Invalid evidence file path",
        )

    if (
        not evidence_path.is_file()
        or evidence_path.suffix.lower() != ".json"
    ):
        raise HTTPException(
            status_code=404,
            detail="Evidence JSON file not found",
        )

    actual_sha256 = hashlib.sha256(
        evidence_path.read_bytes()
    ).hexdigest()

    verified = (
        actual_sha256.lower() == expected_sha256.lower()
    )

    return {
        "file": evidence_path.name,
        "expected_sha256": expected_sha256,
        "actual_sha256": actual_sha256,
        "integrity_status": (
            "verified" if verified else "mismatch"
        ),
        "verified": verified,
    }
