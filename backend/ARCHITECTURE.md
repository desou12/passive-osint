
# System Architecture – Passive OSINT Evidence Generator

## 1. Architecture Overview

```mermaid
flowchart TD
    A[User] --> B[React Frontend]
    B --> C[FastAPI Backend]
    C --> D[Domain Validation]

    D --> E[DNS Lookup]
    D --> F[RDAP Lookup]
    D --> G[HTTP Headers]
    D --> H[WAF Detection]
    D --> I[Subdomain Discovery - crt.sh]

    E --> J[Evidence Collection]
    F --> J
    G --> J
    H --> J
    I --> J

    J --> K[Load Latest Prior Snapshot]
    K --> L[Compare Evidence Snapshots]
    J --> L
    L --> M[JSON Evidence and Change Storage]
    M --> N[SHA-256 Hashing]
    N --> O[Manifest and Chain of Custody]
    O --> P[PDF Report Generator]

    P --> Q[Report Download]
    M --> R[Evidence Verification]
    R --> S[Integrity Status]
    
    Q --> B
    S --> B
```

## 2. Main Components

- **Frontend:** React-based dashboard for domain input and result display.
- **Backend:** FastAPI handles requests and coordinates analysis.
- **DNS Module:** Collects DNS records.
- **RDAP Module:** Retrieves domain registration information.
- **HTTP Module:** Collects HTTP response headers.
- **WAF Module:** Attempts to identify Web Application Firewalls.
- **Subdomain Module:** Discovers subdomains using crt.sh.
- **Evidence Storage:** Saves collected results in JSON format.
- **Change Analysis:** Compares against the latest snapshot for the same domain and reports added, removed, changed, and unavailable sources.
- **Hashing:** Generates SHA-256 hashes for integrity checking.
- **PDF Generator:** Creates downloadable evidence reports.

## 3. Working Flow

1. User enters a domain in the dashboard.
2. Backend validates the domain name.
3. OSINT modules collect publicly available information.
4. Results are compared with the latest previous snapshot for the exact domain.
5. The current evidence and change summary are stored together as JSON.
6. SHA-256 hash is generated for integrity verification.
7. A PDF evidence report is generated with before/after changes.
8. User can download current/previous snapshots and the report, then verify evidence integrity.

## 4. Technology Stack

- Frontend: React.js, Vite, CSS
- Backend: Python, FastAPI
- Libraries: Requests, dnspython, ReportLab
- Data Format: JSON
- Integrity Algorithm: SHA-256
- External Data Source: crt.sh

## 5. Limitations

- Results depend on external services and network availability.
- Subdomain discovery depends on crt.sh data.
- WAF detection may not identify every firewall.
- SHA-256 verification checks file integrity against the expected hash; it does not independently prove the origin or authenticity of evidence.

## 6. Ethical Usage

This tool is intended for authorized passive reconnaissance, educational purposes, and security research. Users should only investigate domains they are authorized to assess.
