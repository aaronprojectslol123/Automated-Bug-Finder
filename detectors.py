
import re
import ssl
import socket

from datetime import datetime, timezone
from urllib.parse import urlparse


def finding(
    kind,
    name,
    description="Potential security issue detected.",
    severity="Low",
    url="",
    recommendation="Review this finding manually."
):
    return {
        "type": kind,
        "name": name,
        "description": description,
        "severity": severity,
        "confidence": "Medium",
        "url": url,
        "recommendation": recommendation
    }


# SECURITY HEADERS

def check_headers(response):

    findings = []

    required = {
        "Content-Security-Policy":
            "Helps reduce script injection risks.",
        "X-Content-Type-Options":
            "Helps prevent MIME sniffing.",
        "X-Frame-Options":
            "Helps reduce clickjacking.",
        "Strict-Transport-Security":
            "Encourages secure HTTPS connections."
    }

    for header, explanation in required.items():

        if header not in response.headers:

            findings.append(finding(
                "Missing Security Header",
                header,
                explanation,
                "Medium",
                response.url,
                f"Review and configure the {header} header."
            ))

    return findings


# COOKIE SECURITY

def check_cookies(response):

    findings = []

    for cookie in response.cookies:

        if not cookie.secure:
            findings.append(finding(
                "Cookie Security",
                f"Missing Secure flag: {cookie.name}",
                "Cookie does not have the Secure attribute.",
                "Medium",
                response.url,
                "Set Secure when transmitting cookies over HTTPS."
            ))

        if not cookie.has_nonstandard_attr("HttpOnly"):
            findings.append(finding(
                "Cookie Security",
                f"Missing HttpOnly flag: {cookie.name}",
                "Cookie does not have the HttpOnly attribute.",
                "Medium",
                response.url,
                "Use HttpOnly when JavaScript access is unnecessary."
            ))

        if not cookie.has_nonstandard_attr("SameSite"):
            findings.append(finding(
                "Cookie Security",
                f"Cookie does not specify SameSite: {cookie.name}",
                "Cookie does not specify a SameSite attribute.",
                "Low",
                response.url,
                "Configure an appropriate SameSite policy."
            ))

    return findings


# INFORMATION DISCLOSURE

def check_information_disclosure(response):

    findings = []

    server = response.headers.get("Server", "")
    powered_by = response.headers.get("X-Powered-By", "")

    if server:
        findings.append(finding(
            "Information Disclosure",
            "Server header exposed",
            f"Server information exposed: {server}",
            "Low",
            response.url,
            "Consider limiting unnecessary server version information."
        ))

    if powered_by:
        findings.append(finding(
            "Information Disclosure",
            "Technology information exposed",
            f"Technology information exposed: {powered_by}",
            "Low",
            response.url,
            "Review whether this header needs to be public."
        ))

    return findings


# IMPROVED PASSIVE XSS INDICATORS

def check_xss_indicators(response):

    findings = []

    html = response.text[:500000]

    patterns = [
        (
            r"<script\b",
            "Script element detected"
        ),
        (
            r"\bonerror\s*=",
            "Inline error event handler detected"
        ),
        (
            r"\bonload\s*=",
            "Inline load event handler detected"
        ),
        (
            r"javascript:",
            "JavaScript URL detected"
        ),
        (
            r"\bdocument\.write\s*\(",
            "Dynamic document writing detected"
        ),
        (
            r"\binnerHTML\s*=",
            "Dynamic HTML assignment detected"
        )
    ]

    for pattern, description in patterns:

        if re.search(pattern, html, re.I):

            findings.append(finding(
                "Potential XSS Indicator",
                description,
                "A script-related HTML or JavaScript pattern was detected. "
                "This does not prove that user input is executable.",
                "Low",
                response.url,
                "Review user-controlled content and use context-aware output encoding."
            ))

    return findings


# IMPROVED PASSIVE SQL ERROR INDICATORS

def check_sql_error_indicators(response):

    findings = []

    html = response.text[:500000]

    patterns = [
        r"SQL syntax.*MySQL",
        r"Warning.*mysql_",
        r"PostgreSQL.*ERROR",
        r"ORA-\d{5}",
        r"Microsoft SQL Server.*Error",
        r"SQLite.*error",
        r"Unclosed quotation mark after the character string",
        r"ODBC SQL Server Driver",
        r"SQLSTATE\[[0-9A-Z]+\]"
    ]

    for pattern in patterns:

        if re.search(pattern, html, re.I):

            findings.append(finding(
                "Possible Database Error Disclosure",
                "Database error pattern detected",
                "A response contains text resembling a database error.",
                "Medium",
                response.url,
                "Avoid exposing detailed database errors in public responses."
            ))

            break

    return findings


# TECHNOLOGY DETECTION

def detect_technologies(response):

    technologies = []

    server = response.headers.get("Server", "")
    powered_by = response.headers.get("X-Powered-By", "")
    html = response.text[:500000]

    if "apache" in server.lower():
        technologies.append("Apache")

    if "nginx" in server.lower():
        technologies.append("Nginx")

    if "iis" in server.lower():
        technologies.append("Microsoft IIS")

    if "php" in powered_by.lower():
        technologies.append("PHP")

    if "express" in powered_by.lower():
        technologies.append("Express.js")

    if re.search(r"wp-content|wp-includes", html, re.I):
        technologies.append("WordPress")

    return list(dict.fromkeys(technologies))


# SSL / TLS ANALYSIS

def check_ssl_tls(url):

    findings = []

    parsed = urlparse(url)

    if parsed.scheme != "https":

        findings.append(finding(
            "SSL/TLS",
            "HTTPS is not enabled",
            "The website URL does not use HTTPS.",
            "Medium",
            url,
            "Configure HTTPS with a valid TLS certificate."
        ))

        return findings

    hostname = parsed.hostname
    port = parsed.port or 443

    try:

        context = ssl.create_default_context()

        with socket.create_connection(
            (hostname, port),
            timeout=5
        ) as connection:

            with context.wrap_socket(
                connection,
                server_hostname=hostname
            ) as secure_socket:

                certificate = secure_socket.getpeercert()

                expiry = datetime.strptime(
                    certificate["notAfter"],
                    "%b %d %H:%M:%S %Y %Z"
                ).replace(tzinfo=timezone.utc)

                remaining = (
                    expiry - datetime.now(timezone.utc)
                ).days

                if remaining < 0:

                    findings.append(finding(
                        "SSL/TLS",
                        "Certificate expired",
                        "The TLS certificate has expired.",
                        "High",
                        url,
                        "Renew the TLS certificate."
                    ))

                elif remaining <= 30:

                    findings.append(finding(
                        "SSL/TLS",
                        "Certificate expiring soon",
                        f"Certificate expires in {remaining} days.",
                        "Medium",
                        url,
                        "Renew the certificate before expiration."
                    ))

    except (OSError, ssl.SSLError, KeyError, ValueError) as exc:

        findings.append(finding(
            "SSL/TLS",
            "Certificate verification failed",
            f"TLS certificate verification could not complete: {exc}",
            "High",
            url,
            "Review the certificate configuration."
        ))

    return findings


# SENSITIVE FILE EXPOSURE INDICATORS

def check_sensitive_file_exposure(response):

    findings = []

    path = urlparse(response.url).path.lower()

    sensitive_names = {
        ".env": "Potential environment file URL",
        ".git/config": "Potential Git configuration URL",
        "config.php.bak": "Potential configuration backup URL",
        "backup.zip": "Potential backup archive URL"
    }

    for filename, description in sensitive_names.items():

        if path.endswith(filename) and response.status_code == 200:

            findings.append(finding(
                "Sensitive File Exposure",
                description,
                "A URL resembling a sensitive file returned HTTP 200. "
                "Exposure is not confirmed.",
                "Medium",
                response.url,
                "Verify access controls and remove public access if unnecessary."
            ))

            break

    return findings
