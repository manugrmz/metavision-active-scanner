"""Cross-site scripting reflejado y heuristicas DOM."""

from __future__ import annotations

import re

from bs4 import BeautifulSoup

from ..models import Confidence, Finding, Severity
from ..payloads import XSS_PARAMS, xss_payloads
from ..utils import random_token
from .base import Module

_DOM_SINKS = re.compile(
    r"(innerHTML\s*=|outerHTML\s*=|document\.write\s*\(|eval\s*\(|"
    r"insertAdjacentHTML\s*\(|\.html\s*\()",
    re.IGNORECASE,
)
_DOM_SOURCES = re.compile(
    r"(location\.(?:hash|search|href)|document\.(?:URL|referrer)|window\.name)",
    re.IGNORECASE,
)


class XSSModule(Module):
    name = "xss"
    title = "Cross-site scripting (XSS)"

    async def run(self) -> list[Finding]:
        findings: list[Finding] = []
        marker = "METAVISION" + random_token(4)
        points = self._prioritized_points()[:70]

        for point in points:
            hit = await self._test_point(point, marker)
            if hit is not None:
                findings.append(hit)

        findings.extend(await self._dom_heuristics())
        return findings

    def _prioritized_points(self):
        points = list(self.ctx.attack_points)
        points.sort(key=lambda p: (p.param.lower() not in XSS_PARAMS, p.location == "form"))
        return points

    async def _test_point(self, point, marker: str) -> Finding | None:
        for payload in xss_payloads(marker):
            resp = await self.inject(point, payload)
            if resp.status == 0 or not resp.text:
                continue
            if not resp.is_html:
                # Un eco en JSON/texto plano no se ejecuta en el navegador.
                continue
            if "<" in payload:
                if payload not in resp.text:
                    # Codificado o ausente: no hay ejecucion.
                    continue
            elif marker not in resp.text:
                continue
            if not _executable_reflection(resp.text, payload, marker):
                # El texto aparece crudo pero el DOM no lo interpreta como
                # codigo (p. ej. dentro de meta content/data-* o de un JSON).
                continue
            confidence = (
                Confidence.CERTAIN if ("<" in payload or ">" in payload) else Confidence.FIRM
            )
            if confidence is Confidence.CERTAIN:
                detail = (
                    "El parametro se refleja sin codificar y el navegador crea "
                    "un elemento ejecutable con el payload."
                )
            else:
                detail = (
                    "El parametro se refleja dentro de un atributo URI ejecutable "
                    "(javascript:); se ejecuta al activar el elemento."
                )
            context = _context_snippet(resp.text, marker)
            return self.finding(
                title="XSS reflejado",
                severity=Severity.HIGH,
                url=resp.url,
                method=point.method,
                parameter=point.param,
                payload=payload,
                description=(
                    f"{detail} Contexto: ...{context}..."
                ),
                impact=(
                    "Robo de cookies de sesion y tokens, ejecucion de acciones "
                    "en nombre de la victima, keylogging y phishing interno."
                ),
                remediation=(
                    "Codificar la salida segun el contexto (HTML, atributo, JS, "
                    "URL) y desplegar una CSP sin 'unsafe-inline'."
                ),
                poc=self.curl_for(point, payload),
                confidence=confidence,
                evidence=[resp.exchange],
                cwe="CWE-79",
                owasp="A03:2021 Injection",
                tags=["xss", "cliente"],
            )
        return None

    async def _dom_heuristics(self) -> list[Finding]:
        """Detecta sinks DOM sin confirmacion de ejecucion (informativo)."""
        pages = self.ctx.crawl.urls[:6]
        sinks: set[str] = set()
        for url in pages:
            resp = await self.client.get(url)
            if resp.status != 200 or not resp.is_html:
                continue
            for match in _DOM_SINKS.finditer(resp.text):
                if _DOM_SOURCES.search(resp.text):
                    sinks.add(match.group(1).strip())
        if not sinks:
            return []
        return [
            self.finding(
                title="Posibles sinks DOM con fuentes controlables",
                severity=Severity.INFO,
                url=self.ctx.target,
                description=(
                    "Se encontraron sinks DOM (" + ", ".join(sorted(sinks)[:6]) +
                    ") junto a fuentes como location.hash/search. Revisar "
                    "manualmente si el flujo permite XSS DOM."
                ),
                remediation=(
                    "Usar textContent, sanitizar con DOMPurify y evitar eval/"
                    "document.write con datos del usuario."
                ),
                confidence=Confidence.TENTATIVE,
                cwe="CWE-79",
                tags=["xss", "dom", "revision-manual"],
            )
        ]


_URI_ATTRS = ("href", "src", "action", "formaction", "xlink:href", "data")


def _executable_reflection(body: str, payload: str, marker: str) -> bool:
    """Comprueba que el DOM resultante contiene el payload como codigo.

    No basta con que el texto aparezca sin codificar: un eco dentro de
    ``meta content``, ``data-*`` o un JSON no se ejecuta. Se parsea la
    respuesta y se busca la estructura que cada payload habria creado.
    """
    soup = BeautifulSoup(body, "html.parser")

    if payload.startswith("<script>"):
        return any(
            marker in (tag.get_text() or "") for tag in soup.find_all("script")
        )
    if payload.startswith('"><svg'):
        return any(
            marker in str(tag.get("onload") or "") for tag in soup.find_all("svg")
        )
    if payload.startswith("'><img"):
        return any(
            marker in str(tag.get("onerror") or "") for tag in soup.find_all("img")
        )
    if payload.startswith('"><details'):
        return any(
            marker in str(tag.get("ontoggle") or "")
            for tag in soup.find_all("details")
        )
    if payload.startswith("javascript:"):
        for tag in soup.find_all(True):
            for attr in _URI_ATTRS:
                value = tag.get(attr)
                if value is None:
                    continue
                text = str(value).strip()
                normalized = text.lower().replace("\n", "").replace("\t", "")
                if marker in text and normalized.startswith("javascript:"):
                    return True
        return False
    return False


def _context_snippet(body: str, marker: str, width: int = 90) -> str:
    index = body.find(marker)
    if index < 0:
        return body[:width]
    start = max(0, index - width)
    end = min(len(body), index + width)
    snippet = body[start:end].replace("\n", " ").replace("\r", " ")
    return re.sub(r"\s+", " ", snippet)
