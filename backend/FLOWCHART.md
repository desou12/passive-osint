
# Project Flowchart – Passive OSINT Evidence Generator

```mermaid
flowchart TD
    A([Start]) --> B[Open OSINT Dashboard]
    B --> C[Enter Target Domain]
    C --> D[Validate Domain]

    D --> E{Valid Domain?}
    E -- No --> F[Display Error Message]
    F --> C

    E -- Yes --> G[Start OSINT Analysis]

    G --> H[Collect DNS Records]
    G --> I[Retrieve RDAP Information]
    G --> J[Collect HTTP Headers]
    G --> K[Detect WAF]
    G --> L[Discover Subdomains]

    H --> M[Combine Evidence]
    I --> M
    J --> M
    K --> M
    L --> M

    M --> N[Load Latest Prior Snapshot for Domain]
    N --> O{Prior Snapshot Found?}
    O -- No --> P[Mark Current Scan as Baseline]
    O -- Yes --> Q[Compare Added, Removed, and Changed Values]
    P --> R[Save Evidence and Comparison as JSON]
    Q --> R
    R --> S[Generate SHA-256 Hash]
    S --> T[Generate PDF Report with Comparison]

    T --> U[Display Analysis and Changes]
    U --> V[Download PDF and JSON Snapshots]
    U --> W[Verify Evidence Integrity]

    V --> X([End])
    W --> Y{Hash Matches?}
    Y -- Yes --> Z[Display VERIFIED]
    Y -- No --> AA[Display MISMATCH]
    Z --> X
    AA --> X
```

## Flowchart Explanation

1. The user opens the dashboard and enters a domain.
2. The backend validates the domain.
3. If invalid, an error message is displayed.
4. If valid, OSINT modules collect domain information.
5. All collected information is combined into evidence.
6. The latest saved snapshot for that exact domain is located, if available.
7. The first scan becomes the baseline; later scans are compared for additions, removals, and changes.
8. The evidence and comparison result are saved into a new JSON snapshot before it is hashed.
9. A PDF report is generated with the change summary.
10. The user can download the current and previous JSON snapshots, the PDF, and verify evidence integrity.
11. The process ends after displaying the results.
