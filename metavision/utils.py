"""Utilidades pequenas y sin dependencias del dominio."""

from __future__ import annotations

import difflib
import html
import re
import secrets
import shlex
from datetime import datetime, timezone
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlsplit, urlunsplit

#: Cabeceras cuyo valor se oculta en las evidencias.
SENSITIVE_HEADERS = {
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "proxy-authorization",
}


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def random_token(nbytes: int = 8) -> str:
    return secrets.token_hex(nbytes)


def truncate(text: str | None, limit: int = 1400) -> str:
    if not text:
        return ""
    text = text.replace("\x00", "")
    if len(text) <= limit:
        return text
    return text[:limit] + "\n... [truncado]"


def header_get(headers: dict[str, str], name: str, default: str = "") -> str:
    """Busqueda de cabecera case-insensitive."""
    name = name.lower()
    for key, value in headers.items():
        if key.lower() == name:
            return value
    return default


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, value in headers.items():
        if key.lower() in SENSITIVE_HEADERS:
            out[key] = _redact_header_value(key, value)
        else:
            out[key] = value
    return out


def _redact_header_value(name: str, value: str) -> str:
    lname = name.lower()
    if lname == "cookie":
        pairs = []
        for part in value.split(";"):
            part = part.strip()
            if not part:
                continue
            key = part.split("=", 1)[0]
            pairs.append(f"{key}=***")
        return "; ".join(pairs)
    if lname == "set-cookie":
        key = value.split("=", 1)[0]
        return f"{key}=***"
    if lname == "authorization":
        scheme = value.split(" ", 1)[0]
        return f"{scheme} ***"
    return "***"


def set_query_param(url: str, name: str, value: str) -> str:
    """Devuelve ``url`` con el parametro ``name`` sustituido por ``value``."""
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    replaced = False
    out: list[tuple[str, str]] = []
    for key, old in pairs:
        if key == name:
            out.append((key, value))
            replaced = True
        else:
            out.append((key, old))
    if not replaced:
        out.append((name, value))
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urlencode(out, doseq=True), "")
    )


def query_params(url: str) -> list[tuple[str, str]]:
    return parse_qsl(urlsplit(url).query, keep_blank_values=True)


def url_path(url: str) -> str:
    return urlsplit(url).path or "/"


def origin_of(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def is_http_url(url: str) -> bool:
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and bool(parts.netloc)


_BINARY_EXT = re.compile(
    r"\.(?:png|jpe?g|gif|webp|svg|ico|bmp|tiff|woff2?|ttf|eot|otf|mp4|webm|mp3|wav|"
    r"avi|mov|pdf|zip|rar|7z|gz|tar|bz2|xz|exe|dll|bin|iso|dmg|apk|jar|class|"
    r"css|map)$",
    re.IGNORECASE,
)


def looks_binary(url: str) -> bool:
    return bool(_BINARY_EXT.search(urlsplit(url).path))


def normalize_url(base: str, href: str) -> str | None:
    """Resuelve ``href`` contra ``base`` y descarta esquemas no navegables."""
    if not href:
        return None
    href = html.unescape(href.strip())
    if href.startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
        return None
    try:
        absolute = urljoin(base, href)
        parts = urlsplit(absolute)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return None
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))


def text_similarity(a: str, b: str) -> float:
    """Similitud 0..1 tolerante a ruido (difflib sobre una muestra)."""
    if a == b:
        return 1.0
    if not a or not b:
        return 0.0
    shortest, longest = (len(a), len(b)) if len(a) <= len(b) else (len(b), len(a))
    if shortest < 0.5 * longest and longest - shortest > 60:
        return 0.0
    return difflib.SequenceMatcher(None, a[:6000], b[:6000], autojunk=False).ratio()


def html_escape(text: str) -> str:
    return html.escape(text, quote=True)


def curl_command(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: str | None = None,
) -> str:
    """Genera un comando curl reproducible como Proof of Concept."""
    parts = ["curl -i -sS", f"-X {method.upper()}"]
    for key, value in (headers or {}).items():
        if key.lower() in ("host", "content-length", "accept-encoding", "connection"):
            continue
        if key.lower() in SENSITIVE_HEADERS:
            continue
        parts.append(f"-H {shlex.quote(f'{key}: {value}')}")
    if body:
        parts.append(f"--data-raw {shlex.quote(body)}")
    parts.append(shlex.quote(url))
    return " ".join(parts)


def quote_param(value: str) -> str:
    return quote(value, safe="")


def flatten(value: object) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple)):
        return ", ".join(flatten(v) for v in value)
    return str(value)
