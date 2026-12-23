
from collections import Counter
import json
from pathlib import Path


REPORT_PATH = Path(__file__).parent / "reports" / "scan_report.json"


def load_report():
    if not REPORT_PATH.exists():
        return None

    try:
        with open(REPORT_PATH, "r", encoding="utf-8") as file:
            report = json.load(file)

        return report if isinstance(report, dict) else None

    except (OSError, json.JSONDecodeError):
        return None


def format_dashboard(report):

    if not report:
        return (
            "=" * 55 + "\n"
            "          AUTOMATED BUG FINDER\n"
            "               DASHBOARD\n"
            "=" * 55 + "\n\n"
            "No valid scan report found.\n"
            "Run a scan first."
        )

    findings = report.get("findings", [])
    summary = report.get("severity_summary", {})
    risk_summary = report.get("risk_summary", {})
    technologies = report.get("technologies_detected", [])

    lines = [
        "=" * 60,
        "               AUTOMATED BUG FINDER",
        "                    DASHBOARD",
        "=" * 60,
        "",
        f"Target: {report.get('target', 'Unknown')}",
        f"Final URL: {report.get('final_url', 'Unknown')}",
        f"Scan date: {report.get('scan_date', 'Unknown')}",
        f"HTTP status: {report.get('status_code', 'Unknown')}",
        f"Pages crawled: {report.get('pages_crawled', 0)}",
        f"Total findings: {len(findings)}",
        "",
        "=" * 60,
        "                 RISK SUMMARY",
        "=" * 60,
        f"Critical:       {risk_summary.get('critical', 0)}",
        f"High:           {risk_summary.get('high', 0)}",
        f"Medium:         {risk_summary.get('medium', 0)}",
        f"Low:            {risk_summary.get('low', 0)}",
        f"Informational:  {risk_summary.get('informational', 0)}",
        "",
        "=" * 60,
        "             DETECTED TECHNOLOGIES",
        "=" * 60,
        ""
    ]

    if technologies:
        for technology in technologies:
            lines.append(f"[+] {technology}")
    else:
        lines.append("No technologies identified.")

    lines.extend([
        "",
        "=" * 60,
        "                SEVERITY SUMMARY",
        "=" * 60,
        f"High:           {summary.get('high', 0)}",
        f"Medium:         {summary.get('medium', 0)}",
        f"Low:            {summary.get('low', 0)}",
        f"Informational:  {summary.get('informational', 0)}",
        "",
        "=" * 60,
        "             FINDINGS BY CATEGORY",
        "=" * 60
    ])

    categories = Counter(
        item.get("type", "Other")
        for item in findings
        if isinstance(item, dict)
    )

    if categories:
        for category, count in categories.items():
            lines.append(f"{category}: {count}")
    else:
        lines.append("No findings detected.")

    lines.extend([
        "",
        "=" * 60,
        "                 DETAILED FINDINGS",
        "=" * 60,
        ""
    ])

    for index, item in enumerate(findings, 1):

        if not isinstance(item, dict):
            continue

        lines.extend([
            f"Finding #{index}",
            "-" * 45,
            f"Name: {item.get('name', 'Unknown')}",
            f"Type: {item.get('type', 'Unknown')}",
            f"Severity: {item.get('severity', 'Info')}",
            f"Confidence: {item.get('confidence', 'Not specified')}",
            f"Risk score: {item.get('risk_score', 'Not calculated')}",
            f"Risk level: {item.get('risk_level', 'Not calculated')}",
            f"URL: {item.get('url', 'Not specified')}",
            f"Description: {item.get('description', 'No description')}",
            f"Recommendation: {item.get('recommendation', 'Review manually')}",
            ""
        ])

    lines.extend([
        "=" * 60,
        "                  IMPORTANT NOTES",
        "=" * 60,
        "Risk scores are estimates, not official CVSS scores.",
        "Technology detection uses visible information.",
        "Findings are indicators, not proof of vulnerabilities.",
        "Manually validate findings on authorized systems.",
        "=" * 60
    ])

    return "\n".join(lines)
