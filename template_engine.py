import json
from pathlib import Path
from detectors import finding

TEMPLATE_PATH = Path(__file__).parent / "templates" / "checks.json"


def load_templates():
    try:
        with open(TEMPLATE_PATH, "r", encoding="utf-8") as file:
            data = json.load(file)
        return data.get("templates", [])
    except (OSError, json.JSONDecodeError):
        return []


def run_templates(response):
    """Run passive response-pattern checks only; no payloads are sent."""
    text = response.text[:1_000_000].lower()
    results = []

    for template in load_templates():
        pattern = str(template.get("contains", "")).lower()
        if pattern and pattern in text:
            results.append(finding(
                template.get("type", "Template Match"),
                template.get("name", "Unnamed template"),
                template.get("description", "A configured response pattern was found."),
                template.get("severity", "Info"),
                response.url
            ))

    return results
