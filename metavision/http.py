"""Cliente HTTP asincrono con alcance, rate limiting y captura de evidencias."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode, urlsplit

import httpx

from .models import HttpExchange
from .scope import OutOfScopeError, Scope
from .utils import redact_headers, truncate

DEFAULT_USER_AGENT = "METAVISION/1.0 (+authorized-security-assessment)"
DEFAULT_ACCEPT = (
    "text/html,application/xhtml+xml,application/xml;q=0.9,"
    "image/avif,image/webp,*/*;q=0.8"
)
_SENSITIVE = {"authorization", "cookie", "x-api-key", "api-key"}


@dataclass
class Response:
    """Respuesta normalizada que consumen los modulos."""

    url: str
    status: int
    headers: dict[str, str]
    text: str
    content: bytes
    elapsed_ms: float
    exchange: HttpExchange
    history: list[str] = field(default_factory=list)
    headers_list: list[tuple[str, str]] = field(default_factory=list)

    def header_values(self, name: str) -> list[str]:
        target = name.lower()
        return [v for k, v in self.headers_list if k.lower() == target]

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 400

    @property
    def location(self) -> str:
        return self.header("location")

    @property
    def content_type(self) -> str:
        return self.header("content-type").lower()

    @property
    def is_html(self) -> bool:
        return "html" in self.content_type or "<html" in self.text[:2000].lower()

    def header(self, name: str, default: str = "") -> str:
        target = name.lower()
        for key, value in self.headers.items():
            if key.lower() == target:
                return value
        return default

    def contains(self, *needles: str) -> bool:
        low = self.text.lower()
        return any(n.lower() in low for n in needles if n)

    def __repr__(self) -> str:  # pragma: no cover - debug
        return f"<Response {self.status} {self.url} {len(self.text)}b>"


class HttpClient:
    """Envoltorio de ``httpx.AsyncClient`` pensado para escaneo defensivo.

    * Verifica el alcance antes de cada peticion.
    * Limita peticiones por host (``rps``) y en paralelo (``concurrency``).
    * Redacta credenciales y guarda un historial acotado de intercambios.
    """

    def __init__(
        self,
        scope: Scope,
        *,
        timeout: float = 12.0,
        concurrency: int = 10,
        rps: float = 8.0,
        verify_tls: bool = True,
        proxy: str | None = None,
        user_agent: str = DEFAULT_USER_AGENT,
        default_headers: dict[str, str] | None = None,
        cookies: str | None = None,
        max_body: int = 2_000_000,
    ) -> None:
        self.scope = scope
        self.timeout = timeout
        self.concurrency = max(1, concurrency)
        self.rps = max(0.0, rps)
        self.verify_tls = verify_tls
        self.proxy = proxy
        self.user_agent = user_agent
        self.default_headers = dict(default_headers or {})
        self.cookies = cookies
        self.max_body = max_body

        self._client: httpx.AsyncClient | None = None
        self._sem = asyncio.Semaphore(self.concurrency)
        self._rate_lock = asyncio.Lock()
        self._next_slot: dict[str, float] = {}
        self.requests = 0
        self.exchanges: list[HttpExchange] = []

    # ------------------------------------------------------------- lifecycle
    async def __aenter__(self) -> "HttpClient":
        headers = {
            "User-Agent": self.user_agent,
            "Accept": DEFAULT_ACCEPT,
            "Accept-Language": "es-ES,es;q=0.9,en;q=0.8",
            "Connection": "keep-alive",
        }
        headers.update(self.default_headers)
        if self.cookies:
            headers["Cookie"] = self.cookies
        self._client = httpx.AsyncClient(
            headers=headers,
            timeout=httpx.Timeout(self.timeout),
            limits=httpx.Limits(
                max_connections=self.concurrency * 2,
                max_keepalive_connections=self.concurrency,
            ),
            verify=self.verify_tls,
            proxy=self.proxy,
            follow_redirects=False,
        )
        return self

    async def __aexit__(self, *exc_info: Any) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    # -------------------------------------------------------------- requests
    async def request(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, str] | None = None,
        data: dict[str, str] | None = None,
        json_body: Any = None,
        headers: dict[str, str] | None = None,
        follow_redirects: bool = False,
        timeout: float | None = None,
        retries: int = 1,
    ) -> Response:
        if self._client is None:
            raise RuntimeError("HttpClient no inicializado (usa 'async with')")

        url = str(url)
        self.scope.check(url)
        await self._throttle(url)

        req_headers = dict(headers or {})
        body_bytes: bytes | None = None
        if data is not None:
            body_bytes = urlencode(data, doseq=True).encode()
            req_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        elif json_body is not None:
            import json as _json

            body_bytes = _json.dumps(json_body).encode()
            req_headers.setdefault("Content-Type", "application/json")

        started = time.perf_counter()
        last_error: Exception | None = None
        resp: httpx.Response | None = None
        attempts = 1 + max(0, retries)
        for attempt in range(attempts):
            try:
                async with self._sem:
                    resp = await self._client.request(
                        method.upper(),
                        url,
                        params=params,
                        content=body_bytes,
                        headers=req_headers,
                        follow_redirects=follow_redirects,
                        timeout=timeout or self.timeout,
                    )
                break
            except (httpx.TransportError, httpx.TimeoutException) as exc:
                last_error = exc
                if attempt + 1 < attempts:
                    await asyncio.sleep(0.15 * (attempt + 1))
            except (httpx.InvalidURL, httpx.TooManyRedirects) as exc:
                # httpx construye la peticion de redireccion aunque no se sigan
                # redirecciones; un Location malformado (payload) lanza aqui.
                last_error = exc
                break
            except httpx.HTTPError as exc:
                last_error = exc
                break

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        self.requests += 1

        if resp is None:
            exchange = HttpExchange(
                method=method.upper(),
                url=url,
                status=0,
                elapsed_ms=elapsed_ms,
                request_headers=redact_headers(req_headers),
                request_body=truncate(
                    body_bytes.decode("utf-8", "replace") if body_bytes else None, 800
                ),
                error=f"{type(last_error).__name__}: {last_error}",
            )
            self._remember(exchange)
            return Response(
                url=url,
                status=0,
                headers={},
                text="",
                content=b"",
                elapsed_ms=elapsed_ms,
                exchange=exchange,
            )

        raw = resp.content[: self.max_body]
        text = raw.decode(resp.encoding or "utf-8", errors="replace")
        header_items = list(resp.headers.multi_items())
        response_headers = {k: v for k, v in header_items}
        # Cabeceras repetidas (set-cookie) se conservan concatenadas.
        exchange = HttpExchange(
            method=method.upper(),
            url=str(resp.request.url),
            status=resp.status_code,
            elapsed_ms=elapsed_ms,
            request_headers=redact_headers(dict(resp.request.headers)),
            request_body=truncate(
                body_bytes.decode("utf-8", "replace") if body_bytes else None, 800
            ),
            response_headers=redact_headers(response_headers),
            response_excerpt=truncate(text, 1600),
        )
        self._remember(exchange)
        return Response(
            url=str(resp.request.url),
            status=resp.status_code,
            headers=response_headers,
            text=text,
            content=raw,
            elapsed_ms=elapsed_ms,
            exchange=exchange,
            history=[str(h.url) for h in resp.history],
            headers_list=header_items,
        )

    async def get(self, url: str, **kwargs: Any) -> Response:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> Response:
        return await self.request("POST", url, **kwargs)

    async def head(self, url: str, **kwargs: Any) -> Response:
        return await self.request("HEAD", url, **kwargs)

    # ------------------------------------------------------------- internals
    def _remember(self, exchange: HttpExchange) -> None:
        self.exchanges.append(exchange)
        if len(self.exchanges) > 400:
            del self.exchanges[:100]

    async def _throttle(self, url: str) -> None:
        if self.rps <= 0:
            return
        host = urlsplit(url).netloc
        interval = 1.0 / self.rps
        async with self._rate_lock:
            now = time.monotonic()
            next_at = self._next_slot.get(host, 0.0)
            wait = next_at - now
            self._next_slot[host] = max(now, next_at) + interval
        if wait > 0:
            await asyncio.sleep(wait)


__all__ = ["HttpClient", "Response", "OutOfScopeError", "DEFAULT_USER_AGENT"]
