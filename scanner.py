
from datetime import datetime, timezone
from urllib.parse import urlparse
import requests

from detectors import (
    check_headers,
    check_cookies,
    check_information_disclosure,
    check_xss_indicators,
    check_sql_error_indicators,
    detect_technologies,
    check_ssl_tls,
    check_sensitive_file_exposure,
)

from template_engine import run_templates
from crawler import crawl


def valid_http_url(url):

    parsed = urlparse(url)

    return (
        parsed.scheme in ("http", "https")
        and bool(parsed.hostname)
    )


def scan_website(url, max_pages=10):

    if not valid_http_url(url):
        raise ValueError(
            "Enter a valid http:// or https:// URL."
        )

    session = requests.Session()

    session.headers.update({
        "User-Agent": "AutomatedBugFinder/1.0 (authorized defensive testing)"
    })

    findings = []
    visited = []
    errors = []
    technologies = []

    try:

        response = session.get(
            url,
            timeout=12,
            allow_redirects=True
        )

        if response.status_code >= 500:
            raise requests.HTTPError(
                f"Server returned HTTP {response.status_code}"
            )

        # Technology detection
        technologies.extend(
            detect_technologies(response)
        )

        # SSL/TLS analysis
        findings.extend(
            check_ssl_tls(response.url)
        )

        # Landing page security checks
        findings.extend(check_headers(response))
        findings.extend(check_cookies(response))
        findings.extend(check_information_disclosure(response))
        findings.extend(check_xss_indicators(response))
        findings.extend(check_sql_error_indicators(response))
        findings.extend(check_sensitive_file_exposure(response))
        findings.extend(run_templates(response))

        # Crawl website
        visited, crawl_errors = crawl(
            url,
            session=session,
            max_pages=max_pages
        )

        errors.extend(crawl_errors)

        # Analyze discovered pages
        for page_url in visited:

            if page_url == response.url:
                continue

            try:

                page_response = session.get(
                    page_url,
                    timeout=10,
                    allow_redirects=True
                )

                technologies.extend(
                    detect_technologies(page_response)
                )

                findings.extend(
                    check_sensitive_file_exposure(page_response)
                )

                findings.extend(
                    check_xss_indicators(page_response)
                )

                findings.extend(
                    check_sql_error_indicators(page_response)
                )

                findings.extend(
                    run_templates(page_response)
                )

            except requests.RequestException as exc:

                errors.append(
                    f"{page_url}: {exc}"
                )

        # Remove duplicate findings
        unique = []
        seen = set()

        for item in findings:

            key = (
                item.get("type"),
                item.get("name"),
                item.get("url", "")
            )

            if key not in seen:
                seen.add(key)
                unique.append(item)

        # Calculate severity
        counts = {
            "high": 0,
            "medium": 0,
            "low": 0,
            "informational": 0
        }

        for item in unique:

            severity = str(
                item.get("severity", "Info")
            ).lower()

            if severity not in (
                "high",
                "medium",
                "low"
            ):
                severity = "informational"

            counts[severity] += 1

        technologies = list(
            dict.fromkeys(technologies)
        )

        # Final report
        report = {
            "tool": "Automated Bug Finder",

            "scan_date": datetime.now(
                timezone.utc
            ).isoformat(),

            "target": url,
            "final_url": response.url,
            "status_code": response.status_code,

            "pages_crawled": len(visited),

            "technologies_detected": technologies,

            "total_findings": len(unique),

            "severity_summary": counts,

            "findings": unique,

            "crawl_errors": errors,

            "notice": (
                "Findings are indicators only and require "
                "manual validation."
            )
        }

        return report

    finally:
        session.close()
