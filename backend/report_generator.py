from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer,
    Table, TableStyle
)
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm


def generate_report(result):
    buffer = BytesIO()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=35,
        leftMargin=35,
        topMargin=35,
        bottomMargin=40,
        title="SentinelX Malware Analysis Report"
    )

    styles = getSampleStyleSheet()
    story = []

    navy = colors.HexColor("#0F172A")
    cyan = colors.HexColor("#0891B2")

    styles["Title"].textColor = navy
    styles["Heading2"].textColor = cyan
    styles["BodyText"].fontSize = 9
    styles["BodyText"].leading = 13

    risk_colors = {
        "Low": "#15803D",
        "Medium": "#A16207",
        "High": "#C2410C",
        "Critical": "#B91C1C",
        "Unknown": "#64748B"
    }

    ml = result.get("ml_analysis", {})
    vt = result.get("virustotal_analysis", {})
    assessment = result.get("assessment", {})

    risk = assessment.get("risk_level", "Unknown")

    def paragraph(value):
        return Paragraph(
            escape(str(value)),
            styles["BodyText"]
        )

    def heading(text):
        story.append(Spacer(1, 14))
        story.append(Paragraph(text, styles["Heading2"]))
        story.append(Spacer(1, 6))

    def table(headers, rows, widths):
        data = [headers]

        for row in rows:
            data.append([paragraph(x) for x in row])

        t = Table(
            data,
            colWidths=widths,
            repeatRows=1
        )

        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), navy),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, 0), 9),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 8),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [
                colors.white,
                colors.HexColor("#F1F5F9")
            ]),
            ("LINEBELOW", (0, 0), (-1, 0), 1, cyan)
        ]))

        story.append(t)

    # TITLE

    story.append(Paragraph(
        "SentinelX",
        styles["Title"]
    ))

    story.append(Paragraph(
        "AI-Powered Malware Analysis Report",
        styles["Heading2"]
    ))

    story.append(Spacer(1, 12))

    # FILE INFORMATION

    heading("1. File Information")

    table(
        ["Property", "Value"],
        [
            ["Scan ID", result.get("scan_id", "N/A")],
            ["Filename", result.get("filename", "N/A")],
            ["File size", f'{result.get("file_size", 0):,} bytes'],
            ["SHA-256", result.get("sha256", "N/A")],
            ["Scan mode", result.get("scan_mode", "N/A")],
            ["Scanned at (UTC)", result.get("scanned_at", "N/A")]
        ],
        [110, 415]
    )

    # THREAT ASSESSMENT

    heading("2. Threat Assessment")

    color = risk_colors.get(risk, "#64748B")

    story.append(Paragraph(
        f'<font color="{color}"><b>'
        f'{escape(risk.upper())} RISK'
        f'</b></font>',
        styles["Heading1"]
    ))

    story.append(paragraph(
        assessment.get("reason", "Insufficient evidence")
    ))

    # MACHINE LEARNING

    heading("3. Machine Learning Analysis")

    if ml.get("status") == "completed":

        table(
            ["Metric", "Result"],
            [
                ["Model", "LightGBM"],
                ["Model version", ml.get("model_version", "N/A")],
                ["Classification", ml.get("prediction", "N/A")],
                [
                    "Malware probability",
                    f'{ml.get("malware_probability", 0):.2f}%'
                ],
                [
                    "Decision threshold",
                    f'{ml.get("threshold", 0) * 100:.0f}%'
                ],
                ["Features analysed", ml.get("feature_count", 0)]
            ],
            [180, 345]
        )

    else:
        story.append(paragraph(
            ml.get("message", "ML analysis unavailable")
        ))

    # VIRUSTOTAL

    heading("4. VirusTotal Intelligence")

    if vt.get("status") == "found":

        total = sum(
            vt.get(key, 0)
            for key in [
                "malicious", "suspicious",
                "harmless", "undetected"
            ]
        )

        table(
            ["Category", "Engine count"],
            [
                ["Malicious", vt.get("malicious", 0)],
                ["Suspicious", vt.get("suspicious", 0)],
                ["Harmless", vt.get("harmless", 0)],
                ["Undetected", vt.get("undetected", 0)],
                ["Assessed engines", total]
            ],
            [300, 225]
        )

        story.append(Spacer(1, 6))

        story.append(paragraph(
            "Unsupported and failed engines are excluded "
            "from the assessed engine count."
        ))

    else:
        story.append(paragraph(
            vt.get("message", "VirusTotal unavailable")
        ))

    # SHAP EXPLANATIONS

    heading("5. Explainable AI - Detection Indicators")

    indicators = ml.get("indicators", [])

    if indicators:

        rows = []

        for item in indicators:
            rows.append([
                item["feature"].replace("_", " ").title(),
                f'{item["value"]:.4f}',
                f'{item["contribution"]:+.4f}',
                item["direction"].title()
            ])

        table(
            ["Feature", "Value", "SHAP score", "Direction"],
            rows,
            [190, 110, 110, 115]
        )

        story.append(Spacer(1, 8))

        story.append(paragraph(
            "Positive SHAP scores push the model towards "
            "a malicious classification. Negative scores "
            "push it towards a benign classification. "
            "These are raw model contributions, not "
            "percentage changes in probability."
        ))

    else:
        story.append(paragraph(
            "No SHAP indicators available."
        ))

    # STATIC FEATURES

    heading("6. Static File Characteristics")

    features = ml.get("features", {})

    if features:

        rows = []

        for key, value in features.items():

            if isinstance(value, float):
                value = f"{value:.4f}"

            rows.append([
                key.replace("_", " ").title(),
                value
            ])

        table(
            ["Feature", "Value"],
            rows,
            [300, 225]
        )

    else:
        story.append(paragraph(
            "Static ML features unavailable."
        ))

    # MODEL EVALUATION

    heading("7. Model Performance")

    table(
        ["Evaluation metric", "Result"],
        [
            ["Dataset", "EMBER 2018"],
            ["Held-out test samples", "20,000"],
            ["Accuracy", "90.48%"],
            ["Precision", "91.63%"],
            ["Recall", "89.10%"],
            ["F1 score", "90.35%"],
            ["ROC AUC", "97.19%"],
            ["False positive rate", "8.14%"],
            ["False positives", "814"],
            ["False negatives", "1,090"]
        ],
        [300, 225]
    )

    # DISCLAIMER

    heading("8. Limitations")

    story.append(paragraph(
        "SentinelX is a research prototype using static "
        "machine learning analysis and external threat "
        "intelligence. A low-risk or benign classification "
        "does not guarantee file safety. Model evaluation "
        "was conducted on historical EMBER dataset features "
        "and may not represent current real-world performance. "
        "Uploaded files are not executed. Signature presence "
        "does not establish signature authenticity."
    ))

    # PAGE FOOTER

    def footer(canvas, document):

        canvas.setStrokeColor(cyan)

        canvas.line(
            35, 30,
            A4[0] - 35, 30
        )

        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.grey)

        canvas.drawString(
            35, 18,
            "SentinelX | Malware Analysis Report"
        )

        canvas.drawRightString(
            A4[0] - 35, 18,
            f"Page {document.page}"
        )

    doc.build(
        story,
        onFirstPage=footer,
        onLaterPages=footer
    )

    buffer.seek(0)

    return buffer