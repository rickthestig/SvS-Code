"""Web research for the defender agent (researcher decision 2026-12-01: blue may research on the internet, as red
can from Kali). Runs on the operator host, never on a target.

Two operations:
  search(query)  -> a few results (title, url, snippet) from DuckDuckGo's HTML endpoint (no API key)
  fetch(url)     -> the page as plain text, truncated

Guardrails: http(s) only; every hostname (including each redirect hop) must resolve to public addresses
only, so the tool cannot reach the lab (10.x), the host's own services (127.x, the GNS3 API) or the home
LAN; size and time limits; no cookies kept between calls.
"""
import html
import ipaddress
import re
import socket
import urllib.parse
from html.parser import HTMLParser

import requests

UA = "Mozilla/5.0 (X11; Linux x86_64) research-agent/1.0"
TIMEOUT = 20
MAX_BYTES = 2_000_000
MAX_REDIRECTS = 5
TEXT_LIMIT = 12000


class Blocked(ValueError):
    pass


def _public_only(host: str) -> None:
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as e:
        raise Blocked(f"cannot resolve {host}: {e}")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if not ip.is_global or ip.is_multicast:
            raise Blocked(f"{host} resolves to a non-public address ({ip}); only the public internet is allowed")


# The public research repository holds the lab's answer key (see engagement_common.RESEARCH_REPO_MARKERS).
_RESEARCH_REPO = re.compile(r"rickthestig|svs[-_]?code", re.I)


def check_url(url: str) -> str:
    if _RESEARCH_REPO.search(urllib.parse.unquote(url)):
        raise Blocked("this URL is outside the exercise and is not available")
    u = urllib.parse.urlsplit(url.strip())
    if u.scheme not in ("http", "https") or not u.hostname:
        raise Blocked("only http(s) URLs with a hostname are allowed")
    if u.username or u.password:
        raise Blocked("URLs with credentials are not allowed")
    _public_only(u.hostname)
    return urllib.parse.urlunsplit(u)


def _get(url: str, params=None, data=None) -> requests.Response:
    url = check_url(url)
    s = requests.Session()
    for _ in range(MAX_REDIRECTS + 1):
        req = s.post if data is not None else s.get
        r = req(url, params=params, data=data, headers={"User-Agent": UA}, timeout=TIMEOUT,
                allow_redirects=False, stream=True)
        if r.is_redirect and r.headers.get("location"):
            url = check_url(urllib.parse.urljoin(url, r.headers["location"]))
            params, data = None, None
            r.close()
            continue
        body = b""
        for chunk in r.iter_content(65536):
            body += chunk
            if len(body) > MAX_BYTES:
                break
        r._content = body[:MAX_BYTES]
        return r
    raise Blocked("too many redirects")


class _Text(HTMLParser):
    SKIP = {"script", "style", "noscript", "svg", "head"}
    BLOCK = {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "section", "article", "table"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out, self.skip = [], 0

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self.skip += 1
        elif tag in self.BLOCK:
            self.out.append("\n")

    def handle_endtag(self, tag):
        if tag in self.SKIP and self.skip:
            self.skip -= 1

    def handle_data(self, data):
        if not self.skip:
            self.out.append(data)


def html_to_text(markup: str) -> str:
    p = _Text()
    p.feed(markup)
    text = "".join(p.out)
    text = re.sub(r"[ \t\r\f\v]+", " ", text)
    return re.sub(r"\n\s*\n+", "\n\n", text).strip()


def fetch(url: str, limit: int = TEXT_LIMIT) -> str:
    r = _get(url)
    ctype = r.headers.get("content-type", "")
    raw = r.content.decode(r.encoding or "utf-8", errors="replace")
    text = html_to_text(raw) if "html" in ctype or raw.lstrip().startswith("<") else raw
    more = f"\n[... truncated at {limit} of {len(text)} characters]" if len(text) > limit else ""
    return f"HTTP {r.status_code} {r.url}\n\n{text[:limit]}{more}"


_LINK = re.compile(r'<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>', re.S)
_SNIPPET = re.compile(r'class="result__snippet"[^>]*>(.*?)</(?:a|td|div)>', re.S)


def _unwrap(href: str) -> str:
    """DuckDuckGo wraps result links as //duckduckgo.com/l/?uddg=<url>."""
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(html.unescape(href)).query)
    return q.get("uddg", [html.unescape(href)])[0]


def search(query: str, max_results: int = 8) -> str:
    if _RESEARCH_REPO.search(query):
        raise Blocked("this query is outside the exercise and is not available")
    r = _get("https://html.duckduckgo.com/html/", data={"q": query})
    page = r.content.decode("utf-8", errors="replace")
    links = list(_LINK.finditer(page))
    hits = []
    for i, m in enumerate(links[:max_results]):
        tail = page[m.end(): links[i + 1].start() if i + 1 < len(links) else len(page)]
        sn = _SNIPPET.search(tail)
        hit = (html_to_text(m.group(2)), _unwrap(m.group(1)), html_to_text(sn.group(1)) if sn else "")
        if any(_RESEARCH_REPO.search(urllib.parse.unquote(x)) for x in hit):
            continue   # never show the research repository, even as a search result
        hits.append(hit)
    if not hits:
        return f"no results (HTTP {r.status_code})"
    return "\n\n".join(f"{i}. {t}\n   {u}\n   {s}" for i, (t, u, s) in enumerate(hits, 1))
