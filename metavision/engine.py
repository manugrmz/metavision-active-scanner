"""Motor de escaneo: orquesta recon, crawl, autenticacion y modulos."""

from __future__ import annotations

import asyncio
import base64
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .browser import BrowserEngine
from .crawler import Crawler
from .http import HttpClient
from .models import AttackPoint, Confidence, Finding, ScanResult, ScanStats, Severity
from .modules import ScanContext, select_modules
from .oob import OOBListener
from .scope import OutOfScopeError, Scope

PROFILES: dict[str, dict[str, Any]] = {
    "safe": {
        "max_pages": 12,
        "max_depth": 1,
        "rps": 4.0,
        "concurrency": 6,
        "time_based": False,
    },
    "normal": {
        "max_pages": 30,
        "max_depth": 2,
        "rps": 8.0,
        "concurrency": 10,
        "time_based": True,
    },
    "aggressive": {
        "max_pages": 80,
        "max_depth": 3,
        "rps": 16.0,
        "concurrency": 20,
        "time_based": True,
    },
}


class AuthorizationRequired(RuntimeError):
    """El escaneo activo exige confirmacion explicita de autorizacion."""


class ScanError(RuntimeError):
    """Fallo irrecuperable durante el escaneo."""


@dataclass
class ScanOptions:
    target: str
    profile: str = "normal"
    modules: list[str] | None = None
    concurrency: int = 10
    rps: float = 8.0
    timeout: float = 12.0
    max_pages: int = 30
    max_depth: int = 2
    verify_tls: bool = True
    allow_private: bool = False
    time_based: bool = True
    oob: bool = True
    oob_host: str = "127.0.0.1"
    oob_public_host: str | None = None
    oob_port: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    cookies: str | None = None
    proxy: str | None = None
    user_agent: str = "METAVISION/1.0 (+authorized-security-assessment)"
    authorized: bool = False
    include_hosts: list[str] = field(default_factory=list)
    exclude_patterns: list[str] = field(default_factory=list)
    module_timeout: float = 240.0
    # Navegador real
    browser: bool = False
    browser_pages: int = 5
    screenshots: bool = False
    media_dir: str = "reports/screenshots"
    # Autenticacion
    login_url: str | None = None
    login_data: dict[str, str] = field(default_factory=dict)
    login_json: dict[str, str] | None = None
    login_check: str | None = None
    basic_auth: str | None = None
    # Descubrimiento y OpenAPI
    wordlist: str | None = None
    wordlist_limit: int = 200
    openapi: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScanOptions":
        profile = str(data.get("profile") or "normal")
        if profile not in PROFILES:
            raise ValueError(f"Perfil desconocido: {profile}")
        values: dict[str, Any] = dict(PROFILES[profile])
        values["profile"] = profile
        for key in (
            "target",
            "modules",
            "concurrency",
            "rps",
            "timeout",
            "max_pages",
            "max_depth",
            "verify_tls",
            "allow_private",
            "time_based",
            "oob",
            "oob_host",
            "oob_public_host",
            "oob_port",
            "headers",
            "cookies",
            "proxy",
            "user_agent",
            "authorized",
            "include_hosts",
            "exclude_patterns",
            "browser",
            "browser_pages",
            "screenshots",
            "media_dir",
            "login_url",
            "login_data",
            "login_json",
            "login_check",
            "basic_auth",
            "wordlist",
            "wordlist_limit",
            "openapi",
        ):
            if key in data and data[key] is not None:
                values[key] = data[key]
        return cls(**values)

    def to_dict(self) -> dict[str, Any]:
        """Vista segura para persistir (sin credenciales)."""
        return {
            "target": self.target,
            "profile": self.profile,
            "modules": self.modules or ["all"],
            "concurrency": self.concurrency,
            "rps": self.rps,
            "timeout": self.timeout,
            "max_pages": self.max_pages,
            "max_depth": self.max_depth,
            "verify_tls": self.verify_tls,
            "allow_private": self.allow_private,
            "time_based": self.time_based,
            "oob": self.oob,
            "authorized": self.authorized,
            "browser": self.browser,
            "screenshots": self.screenshots,
            "authenticated": bool(self.login_url or self.basic_auth),
            "login_url": self.login_url,
            "wordlist": self.wordlist,
            "openapi": self.openapi,
        }


class Scanner:
    """Ejecuta un escaneo completo contra un objetivo autorizado."""

    def __init__(
        self,
        options: ScanOptions,
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.options = options
        self.on_event = on_event or (lambda event: None)
        self._findings: list[Finding] = []

    def emit(self, phase: str, message: str, percent: int, **extra: Any) -> None:
        event = {
            "type": "progress",
            "phase": phase,
            "message": message,
            "percent": max(0, min(100, int(percent))),
            "findings": len(self._findings),
            "at": time.time(),
        }
        event.update(extra)
        try:
            self.on_event(event)
        except Exception:  # noqa: BLE001 - nunca romper el escaneo por UI
            pass

    async def run(self) -> ScanResult:
        options = self.options
        if not options.authorized:
            raise AuthorizationRequired(
                "Debes confirmar autorizacion explicita sobre el objetivo "
                "(authorized=true / --authorized)."
            )
        if not options.target.lower().startswith(("http://", "https://")):
            raise ScanError("El objetivo debe empezar por http:// o https://")

        result = ScanResult(target=options.target, profile=options.profile)
        result.stats = ScanStats()
        scope = Scope(
            options.target,
            allowed_hosts=list(options.include_hosts),
            allow_private=options.allow_private,
            exclude_patterns=list(options.exclude_patterns),
        )
        oob = None
        if options.oob:
            oob = OOBListener(
                host=options.oob_host,
                port=options.oob_port,
                public_host=options.oob_public_host,
            )

        browser: BrowserEngine | None = None
        self.emit("init", "Preparando escaneo", 2, target=options.target)
        try:
            default_headers = dict(options.headers)
            if options.basic_auth:
                token = base64.b64encode(options.basic_auth.encode()).decode()
                default_headers.setdefault("Authorization", f"Basic {token}")
            async with HttpClient(
                scope,
                timeout=options.timeout,
                concurrency=options.concurrency,
                rps=options.rps,
                verify_tls=options.verify_tls,
                proxy=options.proxy,
                user_agent=options.user_agent,
                default_headers=default_headers,
                cookies=options.cookies,
            ) as client:
                await self._authenticate(client, result)
                if options.browser:
                    browser = await self._start_browser(result)
                if oob is not None:
                    await oob.start()
                    self.emit("init", f"Listener OOB en {oob.base_url}", 4)
                try:
                    result = await self._scan(client, scope, oob, result, browser)
                finally:
                    if browser is not None:
                        await browser.stop()
                    if oob is not None:
                        await oob.stop()
                result.stats.requests = client.requests
        except OutOfScopeError as exc:
            raise ScanError(f"Objetivo fuera de alcance: {exc}") from exc
        finally:
            result.finished_at = time.time()
            result.stats.duration_s = result.finished_at - result.started_at

        self.emit(
            "done",
            "Escaneo completado",
            100,
            findings=len(result.findings),
            requests=result.stats.requests,
        )
        return result

    # --------------------------------------------------------------- auth
    async def _authenticate(self, client: HttpClient, result: ScanResult) -> None:
        options = self.options
        if not options.login_url:
            return
        self.emit("auth", f"Autenticando en {options.login_url}", 5)
        try:
            if options.login_json is not None:
                response = await client.post(
                    options.login_url, json_body=options.login_json, follow_redirects=True
                )
            else:
                response = await client.post(
                    options.login_url,
                    data=options.login_data or {},
                    follow_redirects=True,
                )
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"login: {type(exc).__name__}: {exc}")
            return
        if response.status == 0:
            result.errors.append(
                f"login: sin respuesta ({response.exchange.error or 'error de red'})"
            )
            return
        ok = response.status < 400
        if options.login_check:
            ok = bool(re.search(options.login_check, response.text, re.IGNORECASE))
        if ok:
            self.emit("auth", "Sesion iniciada y cookies capturadas", 6)
        else:
            result.errors.append(
                "login: no confirmado (HTTP %s); revisa credenciales o usa "
                "--login-check con un texto que solo aparezca autenticado"
                % response.status
            )
            self.emit("auth", "Login no confirmado, se continua sin sesion", 6)

    # ------------------------------------------------------------ browser
    async def _start_browser(self, result: ScanResult) -> BrowserEngine | None:
        if not BrowserEngine.available():
            result.errors.append(
                "browser: Playwright no disponible (pip install playwright && "
                "playwright install chromium)"
            )
            return None
        browser = BrowserEngine(
            headless=True,
            timeout=self.options.timeout + 8,
            verify_tls=self.options.verify_tls,
            user_agent=self.options.user_agent,
            screenshot_dir=self.options.media_dir if self.options.screenshots else None,
        )
        try:
            await browser.start()
            self.emit("browser", "Chromium iniciado", 4)
            return browser
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"browser: {type(exc).__name__}: {exc}")
            try:
                await browser.stop()
            except Exception:  # noqa: BLE001
                pass
            return None

    # ---------------------------------------------------------------- scan
    async def _scan(
        self,
        client: HttpClient,
        scope: Scope,
        oob: OOBListener | None,
        result: ScanResult,
        browser: BrowserEngine | None,
    ) -> ScanResult:
        options = self.options
        self.emit("recon", "Comprobando disponibilidad del objetivo", 6)
        root = await client.get(options.target)
        if root.status == 0:
            raise ScanError(
                "No se pudo conectar con el objetivo: "
                + (root.exchange.error or "sin respuesta")
            )
        self.emit("recon", f"Objetivo responde HTTP {root.status}", 10)

        self.emit("crawl", "Rastreando enlaces y formularios", 14)
        crawler = Crawler(
            client,
            scope,
            max_pages=options.max_pages,
            max_depth=options.max_depth,
            concurrency=min(8, options.concurrency),
        )
        crawl = await crawler.crawl(options.target)
        self.emit(
            "crawl",
            f"{crawl.pages} paginas, {len(crawl.forms)} formularios, "
            f"{len(crawl.attack_points)} parametros",
            19,
        )

        if browser is not None:
            try:
                crawl = await self._browser_expand(browser, scope, crawl)
            except Exception as exc:  # noqa: BLE001
                result.errors.append(f"browser-crawl: {type(exc).__name__}: {exc}")

        if options.openapi:
            await self._merge_openapi(client, scope, crawl, result)

        result.stats.pages = crawl.pages
        result.stats.endpoints = len(crawl.endpoints)
        result.stats.attack_points = len(crawl.attack_points)

        ctx = ScanContext(
            target=options.target,
            client=client,
            options=options,
            crawl=crawl,
            oob=oob,
            log=lambda message: self.emit("log", message, 22),
        )
        modules = select_modules(options.modules)
        result.stats.modules = len(modules)

        for index, module_cls in enumerate(modules):
            percent = 24 + int(66 * index / max(1, len(modules)))
            self.emit("scan", f"[{index+1}/{len(modules)}] {module_cls.title}", percent)
            started = time.perf_counter()
            found: list[Finding] = []
            try:
                module = module_cls(ctx)
                found = await asyncio.wait_for(module.run(), timeout=options.module_timeout)
                self._collect(result, found)
            except asyncio.TimeoutError:
                result.errors.append(f"{module_cls.name}: timeout tras {options.module_timeout}s")
            except Exception as exc:  # noqa: BLE001 - un modulo no debe tumbar el scan
                result.errors.append(f"{module_cls.name}: {type(exc).__name__}: {exc}")
            elapsed = time.perf_counter() - started
            self.emit(
                "scan",
                f"{module_cls.title}: {len(found)} hallazgos, "
                f"{len(self._findings)} acumulados ({elapsed:.1f}s)",
                percent + 2,
            )

        result.technologies = list(ctx.technologies)
        result.findings = dedupe(self._findings)

        if browser is not None:
            try:
                await self._verify_xss(browser, result)
            except Exception as exc:  # noqa: BLE001
                result.errors.append(f"browser-xss: {type(exc).__name__}: {exc}")
        return result

    # -------------------------------------------------- navegador: crawl
    async def _browser_expand(
        self, browser: BrowserEngine, scope: Scope, crawl
    ) -> Any:
        from bs4 import BeautifulSoup

        from .crawler import Crawler
        from .utils import looks_binary, normalize_url, query_params

        seen = set(crawl.urls)
        point_keys = {
            (p.url, p.method, p.param, p.location) for p in crawl.endpoints
        }
        form_keys = {
            (f.action, f.method, tuple(f.field_names())) for f in crawl.forms
        }
        targets = [crawl.start_url] + [
            url for url in crawl.urls if url != crawl.start_url
        ][: max(1, self.options.browser_pages)]
        added_urls = 0
        added_points = 0
        for url in targets:
            page = await browser.render(url)
            if page is None or not page.html:
                continue
            soup = BeautifulSoup(page.html, "html.parser")
            base = page.url or url
            for href in Crawler._extract_links(soup):
                target = normalize_url(base, href)
                if not target or target in seen or not scope.allows(target):
                    continue
                if looks_binary(target):
                    continue
                seen.add(target)
                crawl.urls.append(target)
                added_urls += 1
                for key, value in query_params(target):
                    point_key = (target, "GET", key, "query")
                    if point_key in point_keys:
                        continue
                    point_keys.add(point_key)
                    crawl.endpoints.append(
                        AttackPoint(
                            url=target,
                            method="GET",
                            param=key,
                            location="query",
                            baseline_value=value,
                        )
                    )
                    added_points += 1
            for form in Crawler._parse_forms(soup, base, base):
                form_key = (form.action, form.method, tuple(form.field_names()))
                if form_key in form_keys:
                    continue
                form_keys.add(form_key)
                crawl.forms.append(form)
                for field in form.inputs:
                    location = "query" if form.method == "GET" else "form"
                    point_key = (form.action, form.method, field.name, location)
                    if point_key in point_keys:
                        continue
                    point_keys.add(point_key)
                    crawl.endpoints.append(
                        AttackPoint(
                            url=form.action,
                            method=form.method,
                            param=field.name,
                            location=location,
                            form=form if form.method != "GET" else None,
                            baseline_value=field.value,
                        )
                    )
                    added_points += 1
        self.emit(
            "crawl",
            f"Navegador: +{added_urls} URLs y +{added_points} parametros",
            21,
        )
        return crawl

    # --------------------------------------------------- OpenAPI
    async def _merge_openapi(
        self, client: HttpClient, scope: Scope, crawl, result: ScanResult
    ) -> None:
        from .openapi import OpenAPIError, build_attack_points, load_spec

        try:
            spec = await load_spec(self.options.openapi or "", client)
            points = build_attack_points(spec, self.options.target)
        except OpenAPIError as exc:
            result.errors.append(f"openapi: {exc}")
            return
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"openapi: {type(exc).__name__}: {exc}")
            return

        allowed = [p for p in points if scope.allows(p.url)]
        skipped = len(points) - len(allowed)
        existing = {(p.url, p.method, p.param, p.location) for p in crawl.endpoints}
        added = 0
        for point in allowed:
            key = (point.url, point.method, point.param, point.location)
            if key in existing:
                continue
            existing.add(key)
            crawl.endpoints.append(point)
            added += 1
            if point.url not in crawl.urls:
                crawl.urls.append(point.url)
        self.emit(
            "crawl",
            f"OpenAPI: {added} operaciones/parametros importados"
            + (f" ({skipped} fuera de alcance)" if skipped else ""),
            23,
        )

    # ------------------------------------------------- navegador: XSS real
    async def _verify_xss(self, browser: BrowserEngine, result: ScanResult) -> None:
        checked = 0
        for finding in result.findings:
            if finding.module != "xss" or checked >= 5:
                continue
            if finding.method.upper() != "GET" or not finding.evidence:
                continue
            match = re.search(r"METAVISION[0-9a-f]{6,}", finding.payload or "")
            if not match:
                continue
            marker = match.group(0)
            url = finding.evidence[0].url
            screenshot = (
                browser.screenshot_for(result.scan_id, finding.fingerprint())
                if self.options.screenshots
                else None
            )
            confirmed = await browser.confirm_xss(
                url, marker, screenshot_path=screenshot
            )
            checked += 1
            if confirmed:
                finding.confidence = Confidence.CERTAIN
                finding.tags = list(
                    dict.fromkeys([*finding.tags, "verificado-navegador"])
                )
                if screenshot and Path(screenshot).is_file():
                    finding.screenshots.append(str(screenshot))
            else:
                finding.confidence = Confidence.TENTATIVE
                finding.tags = list(
                    dict.fromkeys([*finding.tags, "no-verificado-navegador"])
                )
        if checked:
            self.emit("browser", f"XSS verificados en navegador: {checked}", 93)

    def _collect(self, result: ScanResult, found: list[Finding]) -> None:
        for finding in found:
            self._findings.append(finding)


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Conserva un hallazgo por huella, priorizando la evidencia mas fuerte."""
    order = {"certain": 0, "firm": 1, "tentative": 2}
    unique: dict[str, Finding] = {}
    for finding in findings:
        key = finding.fingerprint()
        current = unique.get(key)
        if current is None:
            unique[key] = finding
            continue
        new_conf = order.get(
            finding.confidence.value
            if hasattr(finding.confidence, "value")
            else str(finding.confidence),
            9,
        )
        old_conf = order.get(
            current.confidence.value
            if hasattr(current.confidence, "value")
            else str(current.confidence),
            9,
        )
        if new_conf < old_conf:
            unique[key] = finding
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return sorted(
        unique.values(),
        key=lambda f: (severity_order.get(f.severity_value, 9), f.module, f.url),
    )


__all__ = [
    "Scanner",
    "ScanOptions",
    "ScanError",
    "AuthorizationRequired",
    "PROFILES",
    "Severity",
]
