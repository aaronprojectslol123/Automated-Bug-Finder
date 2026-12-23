import requests


def search_nvd(product, version, results_limit=5):
    """
    Optional advisory lookup using manually supplied product/version.
    This does not fingerprint a website or prove the target is affected.
    """
    if not product.strip() or not version.strip():
        raise ValueError("Enter both a product name and version.")

    params = {
        "keywordSearch": f"{product} {version}",
        "resultsPerPage": min(max(int(results_limit), 1), 10),
    }
    headers = {"User-Agent": "AutomatedBugFinder/1.0 educational advisory lookup"}

    response = requests.get(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params=params,
        headers=headers,
        timeout=20,
    )
    response.raise_for_status()
    data = response.json()

    matches = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        descriptions = cve.get("descriptions", [])
        description = next(
            (d.get("value", "") for d in descriptions if d.get("lang") == "en"),
            ""
        )
        metrics = cve.get("metrics", {})
        score = None
        severity = "Unknown"
        for metric_key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
            entries = metrics.get(metric_key, [])
            if entries:
                cvss = entries[0].get("cvssData", {})
                score = cvss.get("baseScore")
                severity = cvss.get("baseSeverity", severity)
                break

        matches.append({
            "id": cve.get("id", "Unknown"),
            "published": cve.get("published", ""),
            "severity": severity,
            "score": score,
            "description": description[:600],
            "url": f"https://nvd.nist.gov/vuln/detail/{cve.get('id', '')}",
        })

    return matches
