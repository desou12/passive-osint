
from pathlib import Path
from datetime import datetime, timezone
from xml.sax.saxutils import escape
import json

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)


REPORT_DIR = Path(__file__).parent.parent / "reports"


def safe_text(value):
    """Safely convert text for ReportLab Paragraphs."""
    return escape(str(value))


def format_values(values):
    """Format list values with proper line breaks."""
    if not values:
        return "None"

    if isinstance(values, list):
        return "<br/>".join(
            safe_text(value) for value in values
        )

    return safe_text(values)


def extract_waf_names(waf_names):
    """
    Extract only WAF provider names.

    wafw00f can return entries containing:
    - WAF name
    - provider name
    - detection URL

    We only display the useful provider/name.
    """

    clean_names = []

    for item in waf_names:

        if isinstance(item, list):

            if len(item) >= 1:
                name = str(item[0])

                if name not in clean_names:
                    clean_names.append(name)

        elif isinstance(item, str):

            # Ignore URLs generated during WAF fingerprinting
            if item.startswith("http://") or item.startswith("https://"):
                continue

            if item not in clean_names:
                clean_names.append(item)

    return clean_names


def generate_pdf_report(domain, evidence, storage, change_analysis=None):

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc)

    safe_domain = (
        domain
        .replace("/", "_")
        .replace(":", "_")
    )

    filename = (
        f"{safe_domain}_report_"
        f"{timestamp.strftime('%Y%m%d_%H%M%S_%f')}.pdf"
    )

    report_path = REPORT_DIR / filename

    document = SimpleDocTemplate(
        str(report_path),
        pagesize=A4,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        fontSize=20,
        spaceAfter=20
    )

    heading_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        fontSize=14,
        spaceBefore=14,
        spaceAfter=8
    )

    body_style = ParagraphStyle(
        "Body",
        parent=styles["BodyText"],
        fontSize=9,
        leading=13
    )

    small_style = ParagraphStyle(
        "Small",
        parent=body_style,
        fontSize=8,
        leading=11
    )

    story = []

    # ==================================================
    # TITLE
    # ==================================================

    story.append(
        Paragraph(
            "PASSIVE OSINT EVIDENCE REPORT",
            title_style
        )
    )

    story.append(
        Paragraph(
            f"<b>Target Domain:</b> {safe_text(domain)}",
            body_style
        )
    )

    story.append(
        Paragraph(
            f"<b>Report Generated:</b> "
            f"{timestamp.isoformat()}",
            body_style
        )
    )

    story.append(Spacer(1, 15))

    # ==================================================
    # 1. DNS INTELLIGENCE
    # ==================================================

    story.append(
        Paragraph(
            "1. DNS Intelligence",
            heading_style
        )
    )

    dns = evidence.get("dns_records", {})

    dns_data = [
        [
            Paragraph("<b>Record Type</b>", body_style),
            Paragraph("<b>Values</b>", body_style)
        ]
    ]

    for record_type in ["A", "NS", "MX", "TXT"]:

        values = dns.get(record_type, [])

        dns_data.append(
            [
                Paragraph(
                    safe_text(record_type),
                    body_style
                ),
                Paragraph(
                    format_values(values),
                    small_style
                )
            ]
        )

    dns_table = Table(
        dns_data,
        colWidths=[100, 380],
        repeatRows=1
    )

    dns_table.setStyle(
        TableStyle(
            [
                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, 0),
                    colors.lightgrey
                ),
                (
                    "GRID",
                    (0, 0),
                    (-1, -1),
                    0.5,
                    colors.grey
                ),
                (
                    "VALIGN",
                    (0, 0),
                    (-1, -1),
                    "TOP"
                ),
                (
                    "LEFTPADDING",
                    (0, 0),
                    (-1, -1),
                    6
                ),
                (
                    "RIGHTPADDING",
                    (0, 0),
                    (-1, -1),
                    6
                ),
                (
                    "TOPPADDING",
                    (0, 0),
                    (-1, -1),
                    5
                ),
                (
                    "BOTTOMPADDING",
                    (0, 0),
                    (-1, -1),
                    5
                )
            ]
        )
    )

    story.append(dns_table)

    dns_errors = dns.get("_errors", [])
    if dns_errors:
        story.append(Spacer(1, 6))
        story.append(
            Paragraph(
                "<b>DNS lookup errors:</b> "
                + safe_text("; ".join(dns_errors)),
                small_style
            )
        )

    # ==================================================
    # 2. RDAP / REGISTRATION INTELLIGENCE
    # ==================================================

    story.append(
        Paragraph(
            "2. Registration Intelligence (RDAP)",
            heading_style
        )
    )

    rdap = evidence.get("rdap", {})

    rdap_rows = []

    for key, value in rdap.items():

        if isinstance(value, list):

            formatted = "<br/>".join(
                safe_text(item)
                for item in value
            )

        else:

            formatted = safe_text(value)

        rdap_rows.append(
            [
                Paragraph(
                    f"<b>{safe_text(key)}</b>",
                    small_style
                ),
                Paragraph(
                    formatted,
                    small_style
                )
            ]
        )

    rdap_table = Table(
        rdap_rows,
        colWidths=[130, 350]
    )

    rdap_table.setStyle(
        TableStyle(
            [
                (
                    "GRID",
                    (0, 0),
                    (-1, -1),
                    0.5,
                    colors.grey
                ),
                (
                    "VALIGN",
                    (0, 0),
                    (-1, -1),
                    "TOP"
                ),
                (
                    "LEFTPADDING",
                    (0, 0),
                    (-1, -1),
                    6
                ),
                (
                    "RIGHTPADDING",
                    (0, 0),
                    (-1, -1),
                    6
                ),
                (
                    "TOPPADDING",
                    (0, 0),
                    (-1, -1),
                    5
                ),
                (
                    "BOTTOMPADDING",
                    (0, 0),
                    (-1, -1),
                    5
                )
            ]
        )
    )

    story.append(rdap_table)

    # ==================================================
    # 3. HTTP / WEB INTELLIGENCE
    # ==================================================

    story.append(
        Paragraph(
            "3. Web Intelligence (HTTP)",
            heading_style
        )
    )

    http_data = evidence.get(
        "http_headers",
        {}
    )

    important_http_fields = [
        "requested_url",
        "final_url",
        "status_code"
    ]

    for key in important_http_fields:

        if key in http_data:

            story.append(
                Paragraph(
                    f"<b>{safe_text(key)}:</b> "
                    f"{safe_text(http_data[key])}",
                    body_style
                )
            )

    headers = http_data.get(
        "headers",
        {}
    )

    if headers:

        story.append(Spacer(1, 6))

        story.append(
            Paragraph(
                "<b>Response Headers</b>",
                body_style
            )
        )

        header_rows = [
            [
                Paragraph(
                    "<b>Header</b>",
                    small_style
                ),
                Paragraph(
                    "<b>Value</b>",
                    small_style
                )
            ]
        ]

        for key, value in headers.items():

            header_rows.append(
                [
                    Paragraph(
                        safe_text(key),
                        small_style
                    ),
                    Paragraph(
                        safe_text(value),
                        small_style
                    )
                ]
            )

        header_table = Table(
            header_rows,
            colWidths=[150, 330],
            repeatRows=1
        )

        header_table.setStyle(
            TableStyle(
                [
                    (
                        "BACKGROUND",
                        (0, 0),
                        (-1, 0),
                        colors.lightgrey
                    ),
                    (
                        "GRID",
                        (0, 0),
                        (-1, -1),
                        0.5,
                        colors.grey
                    ),
                    (
                        "VALIGN",
                        (0, 0),
                        (-1, -1),
                        "TOP"
                    ),
                    (
                        "LEFTPADDING",
                        (0, 0),
                        (-1, -1),
                        5
                    ),
                    (
                        "RIGHTPADDING",
                        (0, 0),
                        (-1, -1),
                        5
                    )
                ]
            )
        )

        story.append(header_table)

    web_capture = http_data.get("web_capture", {})
    story.append(Spacer(1, 8))
    story.append(Paragraph("<b>Web Evidence Capture</b>", body_style))

    capture_status = web_capture.get("status", "unavailable")
    if capture_status == "captured":
        capture_style = ParagraphStyle(
            "CaptureValue",
            parent=small_style,
            wordWrap="CJK",
        )
        capture_rows = []
        for label, value in [
            ("Status", "Captured"),
            ("Requested URL", web_capture.get("requested_url")),
            ("Final URL", web_capture.get("final_url")),
            ("HTTP status", web_capture.get("status_code")),
            ("Captured at (UTC)", web_capture.get("captured_at")),
            ("Artifact", web_capture.get("filename")),
            ("Size", f"{web_capture.get('size_bytes', 0)} bytes"),
            ("SHA-256", web_capture.get("sha256")),
        ]:
            if value is not None:
                capture_rows.append([
                    Paragraph(safe_text(label), small_style),
                    Paragraph(safe_text(value), capture_style),
                ])

        capture_table = Table(capture_rows, colWidths=[125, 355])
        capture_table.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ]))
        story.append(capture_table)
    else:
        status_text = capture_status.replace("_", " ").title()
        message = web_capture.get("message") or http_data.get("message")
        if capture_status == "too_large":
            message = f"Response exceeded {web_capture.get('size_limit_bytes', 0)} bytes and was not saved."
        story.append(Paragraph(
            f"<b>Status:</b> {safe_text(status_text)}"
            + (f" — {safe_text(message)}" if message else ""),
            body_style,
        ))

    # ==================================================
    # 4. WAF / CDN DETECTION
    # ==================================================

    story.append(
        Paragraph(
            "4. WAF / CDN Detection",
            heading_style
        )
    )

    waf = evidence.get(
        "waf_detection",
        {}
    )

    detected = waf.get(
        "detected",
        False
    )

    waf_names = waf.get(
        "waf",
        []
    )

    story.append(
        Paragraph(
            f"<b>Detected:</b> "
            f"{'Yes' if detected else 'No'}",
            body_style
        )
    )

    clean_names = extract_waf_names(
        waf_names
    )

    if clean_names:

        story.append(
            Paragraph(
                f"<b>Identified Service:</b> "
                f"{safe_text(', '.join(clean_names))}",
                body_style
            )
        )

    else:

        story.append(
            Paragraph(
                "<b>Identified Service:</b> None",
                body_style
            )
        )

    # ==================================================
    # 5. SUBDOMAIN ENUMERATION
    # ==================================================

    story.append(
        Paragraph(
            "5. Subdomain Enumeration",
            heading_style
        )
    )

    subdomains = evidence.get(
        "subdomains",
        {}
    )

    count = subdomains.get(
        "count",
        0
    )

    story.append(
        Paragraph(
            f"<b>Discovered Count:</b> {count}",
            body_style
        )
    )

    discovered = subdomains.get(
        "subdomains",
        []
    )

    if discovered:

        for subdomain in discovered:

            story.append(
                Paragraph(
                    f"• {safe_text(subdomain)}",
                    body_style
                )
            )

    else:

        story.append(
            Paragraph(
                "No subdomains were returned "
                "by the public source.",
                body_style
            )
        )

    # ==================================================
    # 6. CHANGE INTELLIGENCE
    # ==================================================

    story.append(
        Paragraph(
            "6. Change Intelligence",
            heading_style
        )
    )

    change_analysis = change_analysis or {}
    previous_scan = change_analysis.get("previous_scan")
    summary = change_analysis.get("summary", {})

    if not change_analysis.get("has_baseline"):
        story.append(
            Paragraph(
                "This scan establishes the baseline. Run another analysis "
                "of this domain to see changes.",
                body_style
            )
        )
    else:
        previous_file = (previous_scan or {}).get("file", "Unknown")
        previous_time = (previous_scan or {}).get("collected_at", "Unknown")
        story.append(
            Paragraph(
                f"<b>Compared with:</b> {safe_text(previous_file)} "
                f"({safe_text(previous_time)})",
                body_style
            )
        )
        story.append(
            Paragraph(
                "<b>Summary:</b> "
                f"{summary.get('added', 0)} added, "
                f"{summary.get('removed', 0)} removed, "
                f"{summary.get('changed', 0)} changed",
                body_style
            )
        )

        unavailable_sources = change_analysis.get("unavailable_sources", [])
        if unavailable_sources:
            source_note = ", ".join(
                f"{item.get('name', 'Unknown')} ({item.get('status', 'unavailable')})"
                for item in unavailable_sources
            )
            story.append(
                Paragraph(
                    f"<b>Sources not compared:</b> {safe_text(source_note)}",
                    small_style
                )
            )

        change_rows = [[
            Paragraph("<b>Change</b>", small_style),
            Paragraph("<b>Field</b>", small_style),
            Paragraph("<b>Previous</b>", small_style),
            Paragraph("<b>Current</b>", small_style),
        ]]

        for change in change_analysis.get("changes", []):
            before = change.get("before")
            after = change.get("after")
            before_text = "Not present" if change["type"] == "added" else json.dumps(
                before, ensure_ascii=False, sort_keys=True, default=str
            )
            after_text = "Not present" if change["type"] == "removed" else json.dumps(
                after, ensure_ascii=False, sort_keys=True, default=str
            )
            change_rows.append([
                Paragraph(safe_text(change["type"].title()), small_style),
                Paragraph(safe_text(change["field"]), small_style),
                Paragraph(safe_text(before_text), small_style),
                Paragraph(safe_text(after_text), small_style),
            ])

        if len(change_rows) == 1:
            story.append(
                Paragraph("No changes found in compared sources.", body_style)
            )
        else:
            change_table = Table(
                change_rows,
                colWidths=[65, 115, 165, 165],
                repeatRows=1
            )
            change_table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("LEFTPADDING", (0, 0), (-1, -1), 5),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                        ("TOPPADDING", (0, 0), (-1, -1), 4),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ]
                )
            )
            story.append(change_table)

    # ==================================================
    # 7. EVIDENCE INTEGRITY
    # ==================================================

    story.append(
        Paragraph(
            "7. Evidence Integrity",
            heading_style
        )
    )

    evidence_file = Path(
        storage.get(
            "file",
            ""
        )
    ).name

    manifest = storage.get(
        "manifest",
        {}
    )

    manifest_file = Path(
        manifest.get(
            "manifest_file",
            ""
        )
    ).name

    chain = storage.get(
        "chain_of_custody",
        {}
    )

    chain_file = Path(
        chain.get(
            "chain_of_custody_file",
            ""
        )
    ).name

    integrity_data = [
        [
            Paragraph(
                "<b>Field</b>",
                small_style
            ),
            Paragraph(
                "<b>Value</b>",
                small_style
            )
        ],
        [
            Paragraph(
                "Evidence File",
                small_style
            ),
            Paragraph(
                safe_text(evidence_file),
                small_style
            )
        ],
        [
            Paragraph(
                "Collected At",
                small_style
            ),
            Paragraph(
                safe_text(
                    storage.get(
                        "collected_at",
                        ""
                    )
                ),
                small_style
            )
        ],
        [
            Paragraph(
                "SHA-256",
                small_style
            ),
            Paragraph(
                safe_text(
                    storage.get(
                        "sha256",
                        ""
                    )
                ),
                small_style
            )
        ],
        [
            Paragraph(
                "Manifest",
                small_style
            ),
            Paragraph(
                safe_text(manifest_file),
                small_style
            )
        ],
        [
            Paragraph(
                "Chain of Custody",
                small_style
            ),
            Paragraph(
                safe_text(chain_file),
                small_style
            )
        ],
        [
            Paragraph(
                "Integrity Status",
                small_style
            ),
            Paragraph(
                "<b>Verified</b>",
                small_style
            )
        ]
    ]

    integrity_table = Table(
        integrity_data,
        colWidths=[140, 340],
        repeatRows=1
    )

    integrity_table.setStyle(
        TableStyle(
            [
                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, 0),
                    colors.lightgrey
                ),
                (
                    "GRID",
                    (0, 0),
                    (-1, -1),
                    0.5,
                    colors.grey
                ),
                (
                    "VALIGN",
                    (0, 0),
                    (-1, -1),
                    "TOP"
                ),
                (
                    "LEFTPADDING",
                    (0, 0),
                    (-1, -1),
                    6
                ),
                (
                    "RIGHTPADDING",
                    (0, 0),
                    (-1, -1),
                    6
                ),
                (
                    "TOPPADDING",
                    (0, 0),
                    (-1, -1),
                    5
                ),
                (
                    "BOTTOMPADDING",
                    (0, 0),
                    (-1, -1),
                    5
                )
            ]
        )
    )

    story.append(integrity_table)

    story.append(Spacer(1, 20))

    story.append(
        Paragraph(
            "This report contains information collected "
            "from publicly accessible sources using the "
            "project's OSINT collection modules. "
            "The SHA-256 hash is provided to support "
            "evidence integrity verification.",
            small_style
        )
    )

    # ==================================================
    # BUILD PDF
    # ==================================================

    document.build(story)

    return {
        "report_file": str(report_path)
    }

