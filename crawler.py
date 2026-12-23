from collections import deque
from urllib.parse import urljoin, urlparse, urldefrag
import requests
from bs4 import BeautifulSoup


def crawl(start_url, session=None, max_pages=10):
    own_session = session is None
    session = session or requests.Session()
    start_host = urlparse(start_url).hostname
    queue = deque([start_url])
    visited = []
    errors = []

    try:
        while queue and len(visited) < max_pages:
            current = queue.popleft()
            current, _ = urldefrag(current)
            if current in visited:
                continue
            if urlparse(current).hostname != start_host:
                continue

            try:
                response = session.get(current, timeout=10, allow_redirects=True)
                visited.append(current)
                content_type = response.headers.get("Content-Type", "")
                if "text/html" not in content_type.lower():
                    continue

                soup = BeautifulSoup(response.text[:1_000_000], "html.parser")
                for link in soup.find_all("a", href=True):
                    candidate = urljoin(response.url, link["href"])
                    candidate, _ = urldefrag(candidate)
                    parsed = urlparse(candidate)
                    if parsed.scheme in ("http", "https") and parsed.hostname == start_host:
                        if candidate not in visited and candidate not in queue:
                            queue.append(candidate)
            except requests.RequestException as exc:
                errors.append(f"{current}: {exc}")

        return visited, errors
    finally:
        if own_session:
            session.close()
