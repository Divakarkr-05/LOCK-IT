from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

import aiohttp

from app.services.ssrf_guard import SsrfProtectionError, assert_safe_url_target


MAX_HTML_BYTES = 512_000
MAX_REDIRECTS = 4
ALLOWED_CONTENT_TYPES = {"text/html", "application/xhtml+xml"}
CHROME_TAGS = {"header", "nav", "footer", "aside"}
CHROME_ROLES = {"banner", "navigation", "contentinfo", "complementary"}


class WebsiteInspectionError(ValueError):
    """Raised when a website cannot be safely or meaningfully inspected."""


class _PinnedResolver(aiohttp.abc.AbstractResolver):
    """Resolve only to IPs that passed LOCK-IT's public-address validation."""

    def __init__(self, hostname: str, addresses: list[str]):
        self.hostname = hostname.encode("idna").decode("ascii").lower().rstrip(".")
        self.addresses = addresses

    async def resolve(self, host: str, port: int = 0, family: int = 0):
        normalized_host = host.encode("idna").decode("ascii").lower().rstrip(".")
        if normalized_host != self.hostname or not self.addresses:
            raise OSError("Host was not present in the validated DNS pin set.")
        records = []
        for address in self.addresses:
            ip = ipaddress.ip_address(address)
            records.append({
                "hostname": host,
                "host": address,
                "port": port,
                "family": socket.AF_INET6 if ip.version == 6 else socket.AF_INET,
                "proto": 0,
                "flags": 0,
            })
        return records

    async def close(self) -> None:
        return None


class _PageEvidenceParser(HTMLParser):
    """Extract useful visible page evidence while excluding common browser chrome."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = ""
        self.description = ""
        self.text_parts: list[str] = []
        self.forms: list[dict] = []
        self.links: list[str] = []
        self._in_title = False
        self._skip_stack: list[str] = []
        self._current_form: dict | None = None

    def handle_starttag(self, tag: str, attrs):
        values = {key.lower(): value or "" for key, value in attrs}
        tag = tag.lower()
        role = values.get("role", "").lower()
        should_skip = (
            tag in {"script", "style", "noscript", "svg", "template"}
            or tag in CHROME_TAGS
            or role in CHROME_ROLES
            or "hidden" in values
            or values.get("aria-hidden", "").lower() == "true"
        )
        if self._skip_stack:
            self._skip_stack.append(tag)
            return
        if should_skip:
            self._skip_stack.append(tag)
            return
        if tag == "title":
            self._in_title = True
        if tag == "meta" and values.get("name", "").lower() in {"description", "og:description"}:
            self.description = values.get("content", "")[:500]
        if tag == "form":
            self._current_form = {
                "action": values.get("action", ""),
                "method": values.get("method", "get").lower(),
                "fields": [],
            }
        if self._current_form is not None and tag in {"input", "textarea", "select", "button"}:
            field_type = values.get("type", "").lower()
            if tag == "input":
                field_type = field_type or "text"
            elif tag == "button":
                field_type = field_type or "button"
            else:
                field_type = tag
            self._current_form["fields"].append({
                "type": field_type[:40],
                "name": values.get("name", "")[:80],
            })
        if tag == "a" and values.get("href"):
            self.links.append(values["href"][:500])

    def handle_endtag(self, tag: str):
        tag = tag.lower()
        if tag == "title":
            self._in_title = False
        if self._skip_stack:
            for index in range(len(self._skip_stack) - 1, -1, -1):
                if self._skip_stack[index] == tag:
                    del self._skip_stack[index:]
                    break
            return
        if tag == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None

    def handle_data(self, data: str):
        value = " ".join(data.split())
        if not value or self._skip_stack:
            return
        if self._in_title:
            self.title = (self.title + " " + value).strip()[:300]
        else:
            self.text_parts.append(value)


def _safe_evidence_text(value: str, limit: int = 12000) -> str:
    # Page text is untrusted prompt input; remove control characters and bound it.
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", " ", value)
    return " ".join(cleaned.split())[:limit]


async def inspect_website(url: str, timeout_seconds: float = 8.0) -> dict:
    """
    Fetch a small HTML snapshot without executing JavaScript, submitting forms,
    downloading assets, or following unvalidated redirects. DNS answers are pinned
    to the public IPs validated before each connection to reduce rebinding risk.
    """
    initial = urlsplit(url)
    if initial.username is not None or initial.password is not None:
        raise WebsiteInspectionError("URLs containing embedded username or password credentials are not fetched.")
    current_url = url
    redirects: list[str] = []
    timeout = aiohttp.ClientTimeout(total=max(2.0, min(timeout_seconds, 12.0)), connect=4.0)
    headers = {
        "User-Agent": "LOCK-IT-SecurityInspector/1.0 (+https://github.com/Divakarkr-05/LOCK-IT)",
        "Accept": "text/html,application/xhtml+xml;q=0.9",
        "Accept-Encoding": "identity",
    }

    for hop in range(MAX_REDIRECTS + 1):
        try:
            host, pinned_ips = assert_safe_url_target(current_url, check_dns=True)
        except SsrfProtectionError as exc:
            raise WebsiteInspectionError(f"Blocked unsafe destination: {exc}") from exc
        if not pinned_ips:
            raise WebsiteInspectionError("The domain did not resolve to a public IP address.")

        resolver = _PinnedResolver(host, pinned_ips)
        connector = aiohttp.TCPConnector(resolver=resolver, use_dns_cache=False, limit=1)
        try:
            async with aiohttp.ClientSession(
                connector=connector,
                timeout=timeout,
                headers=headers,
                trust_env=False,
                auto_decompress=False,
            ) as session:
                async with session.get(
                    current_url,
                    allow_redirects=False,
                    max_line_size=8190,
                    max_field_size=8190,
                ) as response:
                    if response.status in {301, 302, 303, 307, 308}:
                        location = response.headers.get("Location")
                        if not location:
                            raise WebsiteInspectionError("The website returned a redirect without a destination.")
                        if hop >= MAX_REDIRECTS:
                            raise WebsiteInspectionError("The website exceeded the redirect limit.")
                        next_url = urljoin(current_url, location)
                        current_parts = urlsplit(current_url)
                        next_parts = urlsplit(next_url)
                        if next_parts.username is not None or next_parts.password is not None:
                            raise WebsiteInspectionError("Redirects containing embedded credentials are blocked.")
                        if current_parts.scheme.lower() == "https" and next_parts.scheme.lower() != "https":
                            raise WebsiteInspectionError("HTTPS-to-HTTP redirect downgrade was blocked.")
                        try:
                            assert_safe_url_target(next_url, check_dns=True)
                        except SsrfProtectionError as exc:
                            raise WebsiteInspectionError(f"Blocked unsafe redirect destination: {exc}") from exc
                        current_url = next_url
                        redirects.append(current_url[:2048])
                        continue

                    if response.status >= 400:
                        raise WebsiteInspectionError(f"The website returned HTTP {response.status}.")
                    content_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
                    if content_type not in ALLOWED_CONTENT_TYPES:
                        raise WebsiteInspectionError("The destination did not return an HTML page.")

                    declared_length = response.headers.get("Content-Length")
                    if declared_length and int(declared_length) > MAX_HTML_BYTES:
                        raise WebsiteInspectionError("The HTML page is larger than the inspection limit.")

                    chunks = []
                    size = 0
                    async for chunk in response.content.iter_chunked(16_384):
                        size += len(chunk)
                        if size > MAX_HTML_BYTES:
                            raise WebsiteInspectionError("The HTML page exceeded the inspection limit.")
                        chunks.append(chunk)
                    raw = b"".join(chunks)
                    encoding = response.charset or "utf-8"
                    html = raw.decode(encoding, errors="replace")
                    parser = _PageEvidenceParser()
                    parser.feed(html)
                    page_text = _safe_evidence_text(" ".join(parser.text_parts))
                    page_url = str(response.url)
                    forms = parser.forms[:20]
                    links = parser.links[:40]
                    return {
                        "status": "completed",
                        "requested_url": url[:2048],
                        "final_url": page_url[:2048],
                        "redirect_chain": redirects,
                        "http_status": response.status,
                        "content_type": content_type,
                        "title": parser.title,
                        "meta_description": parser.description,
                        "page_text_excerpt": page_text,
                        "forms": forms,
                        "links": links,
                        "inspection_method": "static HTML fetch; JavaScript was not executed",
                        "limitations": [
                            "Client-side JavaScript content was not executed or inspected.",
                            "A successful fetch does not prove the website is legitimate.",
                            "Page content is untrusted evidence and may be incomplete or deceptive.",
                        ],
                    }
        except WebsiteInspectionError:
            raise
        except (aiohttp.ClientError, asyncio.TimeoutError, UnicodeError, ValueError) as exc:
            raise WebsiteInspectionError(f"Website inspection failed: {type(exc).__name__}.") from exc

    raise WebsiteInspectionError("The website could not be inspected.")
