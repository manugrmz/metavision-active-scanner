"""Rastreador asincrono del objetivo: URLs, formularios y puntos de inyeccion."""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

from .http import HttpClient, Response
from .models import AttackPoint, FormSpec, InputField
from .scope import Scope
from .utils import is_http_url, looks_binary, normalize_url, query_params

#: Rutas habituales embebidas en JavaScript (SPA, fetch, axios...).
_JS_PATH_RE = re.compile(
    r"""["'`](/(?:[A-Za-z0-9_\-~.%]|%[0-9A-Fa-f]{2})"""
    r"""(?:[A-Za-z0-9_\-~./%]*)(?:\?[A-Za-z0-9_\-~.%&=+]*)?)["'`]"""
)
_SKIP_EXT = re.compile(
    r"\.(?:css|js|png|jpe?g|gif|svg|ico|woff2?|ttf|map|pdf|zip|mp4|webp)(?:$|\?)",
    re.IGNORECASE,
)


@dataclass
class CrawlResult:
    start_url: str
    urls: list[str] = field(default_factory=list)
    forms: list[FormSpec] = field(default_factory=list)
    endpoints: list[AttackPoint] = field(default_factory=list)
    pages: int = 0
    js_hints: list[str] = field(default_factory=list)

    @property
    def attack_points(self) -> list[AttackPoint]:
        return self.endpoints


class Crawler:
    def __init__(
        self,
        client: HttpClient,
        scope: Scope,
        *,
        max_pages: int = 30,
        max_depth: int = 2,
        max_endpoints: int = 400,
        concurrency: int = 5,
    ) -> None:
        self.client = client
        self.scope = scope
        self.max_pages = max(1, max_pages)
        self.max_depth = max(0, max_depth)
        self.max_endpoints = max(10, max_endpoints)
        self.concurrency = max(1, concurrency)

    async def crawl(self, start_url: str) -> CrawlResult:
        result = CrawlResult(start_url=start_url)
        seen: set[str] = {start_url}
        queue: list[tuple[str, int]] = [(start_url, 0)]
        points: dict[tuple[str, str, str, str], AttackPoint] = {}
        forms: dict[tuple[str, str, tuple[str, ...]], FormSpec] = {}

        while queue and result.pages < self.max_pages:
            batch = [queue.pop(0) for _ in range(min(self.concurrency, len(queue)))]
            responses = await asyncio.gather(
                *(self.client.get(url) for url, _ in batch), return_exceptions=True
            )
            for (url, depth), resp in zip(batch, responses):
                if not isinstance(resp, Response) or resp.status == 0:
                    continue
                result.pages += 1
                if url not in result.urls:
                    result.urls.append(url)

                # Puntos de inyeccion de la propia URL.
                for key, value in query_params(url):
                    key_id = (url, "GET", key, "query")
                    points.setdefault(
                        key_id,
                        AttackPoint(
                            url=url,
                            method="GET",
                            param=key,
                            location="query",
                            baseline_value=value,
                        ),
                    )

                if resp.status in (301, 302, 303, 307, 308) and resp.location:
                    target = normalize_url(url, resp.location)
                    if target and target not in seen and self.scope.allows(target):
                        seen.add(target)
                        queue.append((target, depth + 1))

                if not resp.is_html or depth >= self.max_depth:
                    continue

                soup = BeautifulSoup(resp.text, "html.parser")
                base_tag = soup.find("base", href=True)
                page_base = normalize_url(url, base_tag["href"]) or url if base_tag else url

                for form in self._parse_forms(soup, page_base, url):
                    key = (form.action, form.method, tuple(form.field_names()))
                    if key not in forms:
                        forms[key] = form
                    for field in form.inputs:
                        if not field.name:
                            continue
                        location = "query" if form.method == "GET" else "form"
                        pk = (form.action, form.method, field.name, location)
                        points.setdefault(
                            pk,
                            AttackPoint(
                                url=form.action,
                                method=form.method,
                                param=field.name,
                                location=location,
                                form=form if form.method != "GET" else None,
                                baseline_value=field.value,
                            ),
                        )

                for href in self._extract_links(soup):
                    target = normalize_url(page_base, href)
                    if not target or target in seen:
                        continue
                    if looks_binary(target) or _SKIP_EXT.search(target):
                        continue
                    if not self.scope.allows(target):
                        continue
                    seen.add(target)
                    queue.append((target, depth + 1))

                for hint in self._extract_js_paths(resp.text):
                    target = normalize_url(page_base, hint)
                    if not target or target in seen or not self.scope.allows(target):
                        continue
                    if _SKIP_EXT.search(target):
                        continue
                    seen.add(target)
                    result.js_hints.append(target)
                    queue.append((target, depth + 1))

            if len(points) > self.max_endpoints:
                break

        result.forms = list(forms.values())
        result.endpoints = list(points.values())[: self.max_endpoints]
        return result

    # ------------------------------------------------------------- parsers
    @staticmethod
    def _extract_links(soup: BeautifulSoup) -> list[str]:
        hrefs: list[str] = []
        for tag, attr in (
            ("a", "href"),
            ("area", "href"),
            ("link", "href"),
            ("script", "src"),
            ("iframe", "src"),
            ("frame", "src"),
        ):
            for node in soup.find_all(tag):
                value = node.get(attr)
                if value:
                    hrefs.append(value)
        return hrefs

    @staticmethod
    def _extract_js_paths(body: str) -> list[str]:
        hints: list[str] = []
        for match in _JS_PATH_RE.finditer(body):
            candidate = match.group(1)
            if len(candidate) < 2 or candidate.startswith("//"):
                continue
            hints.append(candidate)
            if len(hints) >= 60:
                break
        return list(dict.fromkeys(hints))

    @staticmethod
    def _parse_forms(
        soup: BeautifulSoup, page_base: str, source_url: str
    ) -> list[FormSpec]:
        forms: list[FormSpec] = []
        for node in soup.find_all("form"):
            action = normalize_url(page_base, node.get("action") or page_base) or page_base
            method = (node.get("method") or "GET").upper()
            if method not in ("GET", "POST"):
                method = "GET"
            inputs: list[InputField] = []
            for field in node.find_all(["input", "textarea", "select"]):
                name = field.get("name")
                if not name:
                    continue
                ftype = (field.get("type") or field.name or "text").lower()
                if ftype in ("submit", "button", "reset", "image", "file"):
                    continue
                value = field.get("value") or ""
                if field.name == "textarea":
                    value = field.string or ""
                inputs.append(InputField(name=name, value=value, type=ftype))
            if inputs:
                forms.append(
                    FormSpec(
                        action=action,
                        method=method,
                        inputs=inputs,
                        source_url=source_url,
                        enctype=node.get("enctype") or "application/x-www-form-urlencoded",
                    )
                )
        return forms


def same_origin(url_a: str, url_b: str) -> bool:
    a, b = urlsplit(url_a), urlsplit(url_b)
    return (a.scheme, a.netloc) == (b.scheme, b.netloc)


__all__ = ["Crawler", "CrawlResult", "same_origin"]
