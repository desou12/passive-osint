# Passive OSINT Evidence Generator (OSINT LAB)

A full-stack web application that collects publicly available domain intelligence, captures bounded HTTP response bodies, tracks changes across historical snapshots, packages findings with SHA-256 integrity metadata and chain-of-custody records, and generates downloadable PDF reports.

> **Disclaimer:** Intended for educational purposes and authorized security research only. Analyze only domains you own or have explicit permission to assess.

---

## Key Features

- **DNS Record Collection** — Resolves `A`, `NS`, `MX`, and `TXT` records via `dnspython`.
- **RDAP Registration Lookup** — Fetches domain handle, LDH name, status codes, lifecycle events, and nameservers from `rdap.org`.
- **HTTP Header Analysis** — Probes `https://<domain>` (falling back to `http://<domain>`), following redirects and recording requested URL, final URL, status code, and response headers.
- **Web Evidence Capture** — Saves the fetched response body (`.html` for HTML/XHTML, `.bin` otherwise) up to **2 MB** (`2,097,152` bytes) with its own SHA-256 digest, content type, size, and timestamp.
- **WAF Detection** — Attempts Web Application Firewall fingerprinting using `wafw00f`.
- **Subdomain Discovery** — Queries Certificate Transparency logs (`crt.sh`) with retry logic, deduplicating and filtering out wildcard entries.
- **Snapshot Change Intelligence** — Automatically loads the newest prior JSON snapshot for the exact domain and reports added, removed, and changed values (order-insensitive for lists). Sources reporting lookup errors are marked `unavailable` or `recovered` and excluded from diffing so transient failures are not misreported as removals.
- **Evidence Packaging & Integrity** — Stores each scan as a timestamped JSON package alongside a `_manifest.json` file and a `_chain_of_custody.json` record, protected by SHA-256 hashing.
- **Automated PDF Reporting** — Generates formatted A4 PDF reports with `ReportLab`, including collected evidence and the snapshot change summary.
- **Interactive Dashboard** — React + Vite interface (**OSINT LAB**) with `Dashboard`, `Domain Analysis`, and `Evidence Reports` views, download links, and one-click SHA-256 verification for both evidence JSON files and web captures.

---

## Architecture Overview

```mermaid
flowchart TD
    A[User] --> B[React + Vite Frontend]
    B --> C[FastAPI Backend]
    C --> D[Domain Validation]

    D --> E[DNS Lookup]
    D --> F[RDAP Lookup]
    D --> G[HTTP Headers & Web Capture]
    D --> H[WAF Detection]
    D --> I[Subdomain Discovery - crt.sh]

    E --> J[Evidence Aggregation]
    F --> J
    G --> J
    H --> J
    I --> J

    J --> K[Load Latest Prior Snapshot]
    K --> L[Change Analysis]
    J --> L

    L --> M[Save JSON Evidence + SHA-256]
    M --> N[Manifest & Chain of Custody]
    N --> O[PDF Report Generator]

    O --> B
    M --> P[Integrity Verification Endpoints]
    P --> B
```

---

## Tech Stack

| Layer | Technologies |
| --- | --- |
| **Backend** | Python 3.12 (compatible with 3.11+), FastAPI, Uvicorn |
| **OSINT & Reporting Libraries** | `requests`, `dnspython`, `reportlab`, `wafw00f` |
| **Frontend** | React 19, Vite 8, CSS, Oxlint |
| **Storage & Integrity** | Local JSON/HTML/BIN/PDF artifacts, SHA-256 (`hashlib`) |

---

## Project Structure

```text
passive-osint/
├── backend/
│   ├── main.py                      # FastAPI app, CORS, validation, API endpoints
│   ├── modules/
│   │   ├── dns_lookup.py            # A, NS, MX, TXT resolution
│   │   ├── rdap.py                  # rdap.org domain registration lookup
│   │   ├── http_headers.py          # HTTP(S) header fetch + bounded body read
│   │   ├── web_capture.py           # Response body capture (2 MB limit) + SHA-256
│   │   ├── waf_detection.py         # wafw00f fingerprinting wrapper
│   │   ├── subdomains.py            # crt.sh Certificate Transparency lookup
│   │   ├── change_analysis.py       # Historical snapshot loading & diffing
│   │   ├── evidence_storage.py      # Timestamped JSON package persistence
│   │   ├── hashing.py               # SHA-256 file hashing helper
│   │   ├── manifest.py              # *_manifest.json generator
│   │   ├── chain_of_custody.py      # *_chain_of_custody.json generator
│   │   └── pdf_report.py            # ReportLab PDF report generator
│   ├── evidence/                    # Runtime-generated (gitignored, auto-created)
│   ├── reports/                     # Runtime-generated (gitignored, auto-created)
│   ├── ARCHITECTURE.md
│   ├── FLOWCHART.md
│   ├── TESTING.md
│   └── README.md
├── frontend/
│   ├── public/
│   ├── src/
│   │   ├── App.jsx                  # Dashboard UI & API integration
│   │   ├── App.css
│   │   ├── index.css
│   │   └── main.jsx
│   ├── index.html
│   ├── package.json
│   └── vite.config.js
├── .gitignore
└── README.md
```

---

## Prerequisites

- **Python** 3.11 or 3.12+
- **Node.js** (LTS recommended) and **npm**
- Internet access for live DNS, RDAP, HTTP, WAF, and `crt.sh` queries

---

## Setup & Running Guide

### 1. Clone the Repository

```bash
git clone https://github.com/desou12/passive-osint.git
cd passive-osint
```

### 2. Backend Setup (FastAPI)

Create and activate a virtual environment in the project root:

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**macOS / Linux:**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:
```bash
pip install fastapi uvicorn requests dnspython reportlab wafw00f
```

Start the backend server from the **project root** (required so `backend.main:app` imports resolve properly):
```bash
python -m uvicorn backend.main:app --reload
```

- Backend API: `http://127.0.0.1:8000`
- Interactive Swagger docs: `http://127.0.0.1:8000/docs`

### 3. Frontend Setup (React + Vite)

In a **second terminal**:

```bash
cd frontend
npm install
npm run dev
```

- Frontend URL: `http://localhost:5173`

> **Note:** CORS in `backend/main.py` defaults to `http://localhost:5173` and `http://127.0.0.1:5173` (override via `ALLOWED_ORIGINS`). The frontend defaults to `http://127.0.0.1:8000` (override via `VITE_API_BASE_URL`).

### 4. Useful Frontend Commands

Run inside `frontend/`:

| Command | Description |
| --- | --- |
| `npm run dev` | Start Vite development server |
| `npm run build` | Build production bundle into `frontend/dist/` |
| `npm run preview` | Preview the production build locally |
| `npm run lint` | Run `oxlint` checks |

---

## Deployment (Vercel + Render)

This repository includes ready-to-use configs for deploying the backend on **Render** (`render.yaml`, `backend/requirements.txt`) and the frontend on **Vercel** (`frontend/vercel.json`, `frontend/.env.example`).

### 1. Deploy the Backend on Render

1. Push your repository to GitHub.
2. In the [Render Dashboard](https://dashboard.render.com/), choose **New → Blueprint** and select this repository (Render automatically reads `render.yaml`).
   - Alternatively, create a **Web Service** manually with:
     - **Runtime:** Python (`PYTHON_VERSION=3.12.3`)
     - **Build Command:** `pip install -r backend/requirements.txt`
     - **Start Command:** `uvicorn backend.main:app --host 0.0.0.0 --port $PORT`
     - **Health Check Path:** `/`
3. Leave `ALLOWED_ORIGINS` blank for now (you will fill it in after Vercel gives you a URL) and deploy.
4. Copy the generated backend URL (e.g., `https://passive-osint-backend.onrender.com`).

> **Note:** On Render's free tier, the service spins down after inactivity (~30–50s cold start on the next request) and local files in `backend/evidence/` and `backend/reports/` are **ephemeral** (cleared on restart/redeploy). For persistent snapshot history and downloadable reports across restarts, upgrade to a paid plan and attach a Persistent Disk mounted at the backend evidence/report paths.

### 2. Deploy the Frontend on Vercel

1. In the [Vercel Dashboard](https://vercel.com/new), import this GitHub repository.
2. Set **Root Directory** to `frontend` (Vercel automatically picks up `frontend/vercel.json`).
3. Add the environment variable:
   - `VITE_API_BASE_URL` = your Render backend URL (e.g., `https://passive-osint-backend.onrender.com`, with no trailing slash).
4. Deploy and copy your Vercel URL (e.g., `https://your-app.vercel.app`).

### 3. Finish CORS Configuration on Render

1. In your Render backend service → **Environment**, set:
   - `ALLOWED_ORIGINS` = `https://your-app.vercel.app` (comma-separate multiple origins; add `http://localhost:5173` if you want local dev hitting the hosted API).
   - *(Optional)* `ALLOWED_ORIGIN_REGEX` = regex pattern if you want to allow Vercel preview deployments.
2. Save and redeploy the Render service.

---

## API Endpoints

| Method | Endpoint | Query Parameters | Description |
| --- | --- | --- | --- |
| `GET` | `/` | — | Health/status check |
| `GET` | `/analyze` | `domain` | Validate domain, run all OSINT modules, compare with prior snapshot, save JSON evidence + manifest + custody + web capture, and generate PDF report |
| `GET` | `/download-report` | `path` | Download a generated PDF report from `backend/reports/` |
| `GET` | `/download-evidence` | `filename` | Download a saved evidence JSON snapshot from `backend/evidence/` |
| `GET` | `/download-web-capture` | `filename` | Download a saved web capture (`capture_<32-hex>.html` or `.bin`) from `backend/evidence/` |
| `GET` | `/verify-evidence` | `path`, `expected_sha256` | Recompute SHA-256 of an evidence JSON file and return `verified` or `mismatch` |
| `GET` | `/verify-web-capture` | `filename`, `expected_sha256` | Recompute SHA-256 of a saved web capture and return `verified` or `mismatch` |

All download and verification routes enforce path traversal checks against `backend/evidence/` or `backend/reports/` and restrict allowed filenames/extensions.

---

## Runtime Artifacts & Verification

Each scan creates the following runtime files (ignored by Git and recreated automatically if missing):

- `backend/evidence/<domain>_<YYYYMMDD_HHMMSS_ffffff>.json` — Full evidence package + `change_analysis`
- `backend/evidence/<domain>_<timestamp>_manifest.json` — Evidence filename, SHA-256 hash, creation timestamp
- `backend/evidence/<domain>_<timestamp>_chain_of_custody.json` — Domain, evidence/manifest references, SHA-256, collection timestamp, integrity status
- `backend/evidence/capture_<32-hex>.html` or `.bin` — Captured HTTP response body (when ≤ 2 MB)
- `backend/reports/<domain>_report_<timestamp>.pdf` — Formatted PDF evidence report

### Demonstrating Change Intelligence

Analyze the same domain twice:
1. The **first scan** establishes the baseline (`has_baseline: false`).
2. The **second scan** compares against the newest previous snapshot for that exact domain, displays added/removed/changed fields with before-and-after values, and links to both snapshots.

External responses can change naturally between requests; reported differences reflect observed snapshot changes rather than proof of a security incident.

---

## Limitations

- Availability and speed depend on third-party services (`rdap.org`, `crt.sh`) and target domain reachability.
- `wafw00f` performs active HTTP probing to fingerprint WAFs, so strict passive-only engagements should take this into account.
- Web captures larger than 2 MB are skipped and recorded with `status: "too_large"`.
- SHA-256 verification confirms that a stored file matches its recorded digest; it does not independently prove the authenticity of the original external source.
- Evidence and reports are stored locally on disk without a database or user authentication layer.

---

## Additional Documentation

- [System Architecture](backend/ARCHITECTURE.md)
- [Process Flowchart](backend/FLOWCHART.md)
- [Testing Documentation](backend/TESTING.md)
- [Backend Notes](backend/README.md)
