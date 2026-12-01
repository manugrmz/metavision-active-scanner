"""Server-Side Request Forgery con confirmacion out-of-band."""

from __future__ import annotations

import asyncio

from ..models import Confidence, Finding, Severity
from ..payloads import SSRF_PARAMS, SSRF_SIGNATURES, looks_like_url, ssrf_payloads
from ..utils import curl_command, set_query_param
from .base import Module


class SSRFModule(Module):
    name = "ssrf"
    title = "Server-Side Request Forgery"

    async def run(self) -> list[Finding]:
        points = self._candidates()[:15]
        findings: list[Finding] = []
        findings.extend(await self._oob_phase(points))
        findings.extend(await self._metadata_phase(points))
        return findings

    def _candidates(self):
        return [
            p
            for p in self.ctx.attack_points
            if p.param.lower() in SSRF_PARAMS or looks_like_url(p.baseline_value)
        ]

    async def _oob_phase(self, points) -> list[Finding]:
        if self.oob is None or not self.oob.running:
            return []
        pending = []
        for point in points:
            token = self.oob.token()
            url = self.oob.make_url(token, "/ssrf")
            resp = await self.inject(point, url)
            pending.append((point, token, url, resp))
        if not pending:
            return []
        hits = await asyncio.gather(
            *(self.oob.wait_for(token, 5.0) for _, token, _, _ in pending)
        )
        findings: list[Finding] = []
        for (point, token, url, resp), hit_list in zip(pending, hits):
            if not hit_list:
                continue
            hit = hit_list[0]
            findings.append(
                self.finding(
                    title="SSRF confirmado por callback OOB",
                    severity=Severity.HIGH,
                    url=resp.url,
                    method=point.method,
                    parameter=point.param,
                    payload=url,
                    description=(
                        "El servidor realizo una peticion a la URL controlada por "
                        f"el escaner (callback desde {hit.remote or 'el objetivo'} "
                        f"a {hit.path}). Permite alcanzar servicios internos y "
                        "metadata cloud."
                    ),
                    impact=(
                        "Acceso a la red interna, robo de credenciales de "
                        "instancia (169.254.169.254) y pivotaje a otros servicios."
                    ),
                    remediation=(
                        "Allowlist de hosts y esquemas, resolver y bloquear rangos "
                        "privados, y no seguir redirecciones en fetchers."
                    ),
                    poc=curl_command(
                        "GET", set_query_param(point.url, point.param, url)
                    ),
                    confidence=Confidence.CERTAIN,
                    evidence=[resp.exchange],
                    cwe="CWE-918",
                    owasp="A10:2021 Server-Side Request Forgery",
                    tags=["ssrf", "oob"],
                )
            )
        return findings

    async def _metadata_phase(self, points) -> list[Finding]:
        findings: list[Finding] = []
        for point in points[:8]:
            for payload in ssrf_payloads("http://127.0.0.1/", "probe")[:5]:
                resp = await self.inject(point, payload)
                if resp.status == 0 or not resp.text:
                    continue
                marker = next((s for s in SSRF_SIGNATURES if s in resp.text), None)
                if marker is None:
                    continue
                severity = (
                    Severity.CRITICAL
                    if marker in ("security-credentials", "root:x:0:0:")
                    else Severity.HIGH
                )
                findings.append(
                    self.finding(
                        title="SSRF con lectura de recursos internos",
                        severity=severity,
                        url=resp.url,
                        method=point.method,
                        parameter=point.param,
                        payload=payload,
                        description=(
                            "La respuesta incluye contenido de un recurso interno "
                            f"(marcador: {marker!r}), confirmando SSRF con lectura."
                        ),
                        remediation=(
                            "Bloquear destinos privados/link-local, usar un proxy "
                            "de salida con allowlist y metadatos cloud con IMDSv2."
                        ),
                        poc=self.curl_for(point, payload),
                        confidence=Confidence.CERTAIN,
                        evidence=[resp.exchange],
                        cwe="CWE-918",
                        owasp="A10:2021 Server-Side Request Forgery",
                        tags=["ssrf", "interno"],
                    )
                )
                break
        return findings
