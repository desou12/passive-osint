# Passive OSINT Evidence Generator

## 1. Project Overview

The Passive OSINT Evidence Generator is a Python-based web application designed to collect publicly available domain information, organize digital evidence, generate PDF reports, and verify evidence integrity using SHA-256 hashing.

The project provides a simple React dashboard for performing domain analysis and viewing collected information.

## 2. Technologies Used

**Frontend**
- React.js
- Vite
- CSS

**Backend**
- Python 3.11
- FastAPI
- Uvicorn

**Libraries**
- Requests
- dnspython
- ReportLab
- wafw00f

## 3. Key Features

1. DNS record collection.
2. Domain registration information using RDAP.
3. HTTP header analysis.
4. WAF/CDN fingerprinting.
5. Subdomain discovery using crt.sh.
6. JSON evidence storage.
7. SHA-256 hash generation.
8. Evidence integrity verification.
9. Automatic PDF report generation.
10. Interactive web dashboard.
11. Historical snapshot comparison with added, removed, and changed findings.
12. Downloadable links to the current and previous evidence snapshots.

## 4. Project Structure

```text
passive-osint/
│
├── backend/
│   ├── main.py
│   ├── modules/
│   │   ├── dns_lookup.py
│   │   ├── rdap.py
│   │   ├── http_headers.py
│   │   ├── waf_detection.py
│   │   ├── subdomains.py
│   │   ├── evidence_storage.py
│   │   ├── hashing.py
│   │   ├── manifest.py
│   │   ├── chain_of_custody.py
│   │   └── pdf_report.py
│   │
│   ├── evidence/
│   └── reports/
│
├── frontend/
│   └── src/
│       ├── App.jsx
│       ├── App.css
│       └── index.css
│
└── README.md
```

## 5. Installation and Setup

### Backend Setup

Open the terminal in the project root directory.

Activate the virtual environment:

```bash
venv\Scripts\activate
```

Install dependencies:

```bash
pip install fastapi uvicorn requests dnspython reportlab wafw00f
```

Start the backend server:

```bash
python -m uvicorn backend.main:app --reload
```

Backend URL:

http://127.0.0.1:8000

API Documentation:

http://127.0.0.1:8000/docs

### Frontend Setup

Open another terminal:

```bash
cd frontend
npm install
npm run dev
```

Frontend URL:

http://localhost:5173/

## 6. API Endpoints

| Endpoint | Description |
|---|---|
| GET / | Backend status |
| GET /analyze | Domain analysis |
| GET /download-report | Download PDF report |
| GET /download-evidence | Download a saved evidence snapshot |
| GET /verify-evidence | Verify evidence integrity |

## 7. Evidence Integrity

The application generates a SHA-256 hash for stored evidence files.

The verification module calculates the hash again and compares it with the stored expected hash.

- VERIFIED: Evidence file matches the expected hash.
- MISMATCH: Evidence file content has changed.

## 8. Working Methodology

1. User enters a domain.
2. Backend validates the domain.
3. Information is collected from configured sources.
4. The latest prior snapshot for the exact domain is loaded, if one exists.
5. Added, removed, and changed values are calculated; failed sources are excluded from comparison.
6. Evidence and comparison results are organized into JSON format.
7. SHA-256 hash is generated for the JSON evidence package.
8. Evidence manifest and custody information are maintained.
9. A PDF report is generated with the comparison summary.
10. User can view snapshot differences, download the JSON/PDF, and verify integrity through the dashboard.

### Snapshot Change Intelligence

The first scan for a domain becomes its baseline. Later scans compare the newest saved snapshot for that exact domain and report added, removed, and changed fields, including before-and-after values. List order does not affect the comparison. Sources that explicitly report lookup errors are marked unavailable and excluded so a temporary failure is not presented as a disappearance. The comparison is saved in the current evidence package before its SHA-256 digest is calculated, and it appears in both the dashboard and PDF report.

For a presentation, analyze the same domain twice. The first result establishes the baseline; the second displays the comparison and links to both JSON snapshots. External data can vary between scans, so each reported difference is an observed change between snapshots, not proof of a security incident.

## 9. Limitations

- External services may experience downtime or request timeouts.
- Subdomain discovery depends on crt.sh availability.
- WAF fingerprinting may involve active HTTP probing.
- Results depend on publicly available information.
- SHA-256 verification confirms file integrity against a reference hash; it does not independently prove the authenticity of the original source.

## 10. Future Scope

- Additional OSINT data sources.
- Improved reporting and visualization.
- Enhanced error handling.
- More verification options.
- Exporting reports in additional formats.
- Improved dashboard responsiveness.

## 11. Ethical Usage

This project is intended for educational purposes and authorized security research.

Users should only analyze domains they own or have permission to investigate.

## 12. Conclusion

The Passive OSINT Evidence Generator demonstrates how publicly available domain information can be collected, organized, stored, and presented through a web-based application.

It also demonstrates the use of cryptographic hashing for checking digital evidence integrity and generating structured PDF reports.
