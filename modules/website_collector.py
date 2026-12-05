import ssl
import json
import socket
import hashlib
import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
from datetime import datetime

try:
    from modules.db import get_conn
except Exception:
    from db import get_conn


DEFAULT_HEADERS = {
    "User-Agent": "GUARDIAN-AI/0.1 Security Email Analyzer"
}


def normalize_url(url: str) -> str:
    url = url.strip()

    if url.startswith("www."):
        url = "https://" + url

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    return url


def get_domain(url: str) -> str:
    return urlparse(url).netloc.lower()


def get_ssl_info(url: str) -> dict:
    parsed = urlparse(url)

    if parsed.scheme != "https":
        return {"has_ssl": False, "error": "URL não usa HTTPS"}

    hostname = parsed.hostname
    port = parsed.port or 443

    try:
        context = ssl.create_default_context()

        with socket.create_connection((hostname, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                version = ssock.version()

        return {
            "has_ssl": True,
            "tls_version": version,
            "cipher": cipher[0] if cipher else None,
            "cert_subject": cert.get("subject"),
            "cert_issuer": cert.get("issuer"),
            "cert_not_before": cert.get("notBefore"),
            "cert_not_after": cert.get("notAfter"),
        }

    except Exception as e:
        return {"has_ssl": False, "error": repr(e)}


def get_favicon(soup: BeautifulSoup, base_url: str) -> dict:
    icon = soup.find("link", rel=lambda x: x and "icon" in str(x).lower())

    if not icon:
        favicon_url = urljoin(base_url, "/favicon.ico")
    else:
        favicon_url = urljoin(base_url, icon.get("href", "/favicon.ico"))

    try:
        r = requests.get(
            favicon_url,
            headers=DEFAULT_HEADERS,
            timeout=10,
            allow_redirects=True,
        )

        if r.status_code >= 400:
            return {
                "favicon_url": favicon_url,
                "favicon_found": False,
                "favicon_hash": None,
            }

        return {
            "favicon_url": favicon_url,
            "favicon_found": True,
            "favicon_hash": hashlib.sha256(r.content).hexdigest(),
            "favicon_size": len(r.content),
            "favicon_content_type": r.headers.get("Content-Type"),
        }

    except Exception as e:
        return {
            "favicon_url": favicon_url,
            "favicon_found": False,
            "error": repr(e),
        }


def extract_links(soup: BeautifulSoup, base_url: str) -> list[str]:
    links = []

    for tag in soup.find_all("a", href=True):
        full_url = urljoin(base_url, tag.get("href"))
        parsed = urlparse(full_url)

        if parsed.scheme not in ("http", "https"):
            continue

        clean_url = full_url.split("#")[0]

        if clean_url not in links:
            links.append(clean_url)

    return links


def collect_page(url: str) -> dict:
    url = normalize_url(url)

    result = {
        "url": url,
        "ok": False,
        "status_code": None,
        "final_url": None,
        "title": None,
        "headers": {},
        "server": None,
        "content_type": None,
        "links": [],
        "favicon": {},
        "ssl": {},
        "error": None,
    }

    try:
        response = requests.get(
            url,
            headers=DEFAULT_HEADERS,
            timeout=15,
            allow_redirects=True,
        )

        result["ok"] = response.ok
        result["status_code"] = response.status_code
        result["final_url"] = response.url
        result["headers"] = dict(response.headers)
        result["server"] = response.headers.get("Server")
        result["content_type"] = response.headers.get("Content-Type")

        result["ssl"] = get_ssl_info(response.url)

        html = response.text or ""
        soup = BeautifulSoup(html, "html.parser")

        title = soup.find("title")
        result["title"] = title.get_text(strip=True) if title else None

        result["links"] = extract_links(soup, response.url)
        result["favicon"] = get_favicon(soup, response.url)

    except Exception as e:
        result["error"] = repr(e)

    return result


def save_scan(email_id, start_url, domain):
    conn = get_conn()
    cur = conn.cursor()

    now = datetime.now().isoformat(timespec="seconds")

    cur.execute("""
    INSERT INTO website_scans (
        email_id, start_url, domain, total_pages, created_at
    )
    VALUES (?, ?, ?, ?, ?)
    """, (email_id, start_url, domain, 0, now))

    conn.commit()
    scan_id = cur.lastrowid
    conn.close()

    return scan_id


def update_scan_total(scan_id, total_pages):
    conn = get_conn()
    cur = conn.cursor()

    cur.execute("""
    UPDATE website_scans
    SET total_pages = ?
    WHERE id = ?
    """, (total_pages, scan_id))

    conn.commit()
    conn.close()


def save_page(scan_id, page):
    conn = get_conn()
    cur = conn.cursor()

    now = datetime.now().isoformat(timespec="seconds")

    cur.execute("""
    INSERT INTO website_pages (
        scan_id, url, final_url, status_code, title,
        server, content_type, headers_json, links_json,
        ssl_json, favicon_json, error, created_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        scan_id,
        page.get("url"),
        page.get("final_url"),
        page.get("status_code"),
        page.get("title"),
        page.get("server"),
        page.get("content_type"),
        json.dumps(page.get("headers", {}), ensure_ascii=False),
        json.dumps(page.get("links", []), ensure_ascii=False),
        json.dumps(page.get("ssl", {}), ensure_ascii=False),
        json.dumps(page.get("favicon", {}), ensure_ascii=False),
        page.get("error"),
        now,
    ))

    conn.commit()
    conn.close()


def save_directory(scan_id, path):
    conn = get_conn()
    cur = conn.cursor()

    now = datetime.now().isoformat(timespec="seconds")

    cur.execute("""
    INSERT INTO website_directories (
        scan_id, path, created_at
    )
    VALUES (?, ?, ?)
    """, (scan_id, path, now))

    conn.commit()
    conn.close()


def crawl_website(start_url: str, email_id=None, max_pages: int = 10) -> dict:
    start_url = normalize_url(start_url)
    base_domain = get_domain(start_url)

    scan_id = save_scan(email_id, start_url, base_domain)

    visited = set()
    queue = [start_url]
    pages = []

    while queue and len(visited) < max_pages:
        url = queue.pop(0)

        if url in visited:
            continue

        if get_domain(url) != base_domain:
            continue

        print(f"Coletando página: {url}")

        page_data = collect_page(url)
        pages.append(page_data)
        visited.add(url)

        save_page(scan_id, page_data)

        for link in page_data.get("links", []):
            if link not in visited and get_domain(link) == base_domain:
                queue.append(link)

    directories = sorted({
        urlparse(page["final_url"] or page["url"]).path or "/"
        for page in pages
        if page.get("final_url") or page.get("url")
    })

    for path in directories:
        save_directory(scan_id, path)

    update_scan_total(scan_id, len(pages))

    return {
        "scan_id": scan_id,
        "start_url": start_url,
        "domain": base_domain,
        "total_pages": len(pages),
        "directories": directories,
        "pages": pages,
    }


if __name__ == "__main__":
    result = crawl_website("https://example.com", email_id=None, max_pages=5)

    print("Scan ID:", result["scan_id"])
    print("Domínio:", result["domain"])
    print("Diretórios:", result["directories"])