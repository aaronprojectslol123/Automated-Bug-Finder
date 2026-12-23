
import json
from pathlib import Path

from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas


REPORT_DIR = Path(__file__).parent / "reports"
REPORT_DIR.mkdir(exist_ok=True)


# --------------------------------
# RISK SCORING
# --------------------------------

def calculate_risk_score(item):

    severity = str(
        item.get("severity", "Informational")
    ).lower()

    confidence = str(
        item.get("confidence", "Medium")
    ).lower()

    severity_scores = {
        "critical": 10.0,
        "high": 8.0,
        "medium": 5.0,
        "low": 2.0,
        "informational": 0.0,
        "info": 0.0
    }

    confidence_multipliers = {
        "high": 1.0,
        "medium": 0.8,
        "low": 0.5
    }

    base_score = severity_scores.get(severity, 0.0)

    multiplier = confidence_multipliers.get(
        confidence, 0.8
    )

    return round(base_score * multiplier, 1)


def get_risk_level(score):

    if score >= 9.0:
        return "Critical"

    elif score >= 7.0:
        return "High"

    elif score >= 4.0:
        return "Medium"

    elif score > 0:
        return "Low"

    return "Informational"


def add_risk_scores(report):

    findings = report.get("findings", [])

    for item in findings:

        score = calculate_risk_score(item)

        item["risk_score"] = score
        item["risk_level"] = get_risk_level(score)

    report["total_findings"] = len(findings)

    report["risk_summary"] = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "informational": 0
    }

    for item in findings:

        level = item.get(
            "risk_level", "Informational"
        ).lower()

        report["risk_summary"][level] += 1

    return report


# --------------------------------
# JSON REPORT
# --------------------------------

def save_json(report):

    report = add_risk_scores(report)

    path = REPORT_DIR / "scan_report.json"

    with open(path, "w", encoding="utf-8") as file:

        json.dump(
            report,
            file,
            indent=4
        )

    return path


# --------------------------------
# PDF REPORT
# --------------------------------

def export_pdf(report, destination):

    report = add_risk_scores(report)

    pdf = canvas.Canvas(
        str(destination),
        pagesize=A4
    )

    width, height = A4
    y = height - 45

    def line(text, bold=False):

        nonlocal y

        if y < 55:
            pdf.showPage()
            y = height - 45

        pdf.setFont(
            "Helvetica-Bold" if bold else "Helvetica",
            9
        )

        safe = str(text).encode(
            "latin-1",
            errors="replace"
        ).decode("latin-1")

        pdf.drawString(
            40,
            y,
            safe[:115]
        )

        y -= 14

    line(
        "AUTOMATED BUG FINDER - SECURITY REPORT",
        True
    )

    line(f"Target: {report.get('target', '')}")
    line(f"Date: {report.get('scan_date', '')}")
    line(f"HTTP status: {report.get('status_code', '')}")
    line(f"Pages crawled: {report.get('pages_crawled', 0)}")
    line(f"Total findings: {report.get('total_findings', 0)}")

    line("")
    line("RISK SUMMARY", True)

    summary = report.get("risk_summary", {})

    for level, count in summary.items():

        line(f"{level.title()}: {count}")

    line("")
    line("DETECTED TECHNOLOGIES", True)

    technologies = report.get(
        "technologies_detected", []
    )

    if technologies:

        for technology in technologies:
            line(technology)

    else:
        line("No technologies identified.")

    line("")
    line("DETAILED FINDINGS", True)

    for index, item in enumerate(
        report.get("findings", []), 1
    ):

        line(
            f"{index}. {item.get('name', 'Unknown')}",
            True
        )

        line(
            f"Type: {item.get('type', '')} | "
            f"Severity: {item.get('severity', '')}"
        )

        line(
            f"Risk score: {item.get('risk_score', 0)}"
        )

        line(
            f"Risk level: {item.get('risk_level', 'Informational')}"
        )

        line(
            f"Confidence: {item.get('confidence', 'Unknown')}"
        )

        line(f"URL: {item.get('url', '')}")

        line(
            f"Description: {item.get('description', '')}"
        )

        line(
            f"Recommendation: {item.get('recommendation', '')}"
        )

        line("")

    line(
        "Note: Risk scores are estimates, not official CVSS scores."
    )

    line(
        "Findings require manual validation."
    )

    pdf.save()

    return destination
