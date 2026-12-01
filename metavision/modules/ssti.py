"""Server-Side Template Injection (SSTI)."""

from __future__ import annotations

from ..models import Confidence, Finding, Severity
from ..payloads import SSTI_PAYLOADS
from .base import Module

_SSTI_PARAMS = {
    "name", "title", "page", "template", "view", "content", "message", "msg",
    "text", "subject", "email", "q", "search", "lang", "language", "layout",
    "theme", "file", "include", "username", "user", "comment", "body", "input",
}


class SSTIModule(Module):
    name = "ssti"
    title = "Template injection (SSTI)"

    async def run(self) -> list[Finding]:
        findings: list[Finding] = []
        points = [
            p for p in self.ctx.attack_points if p.param.lower() in _SSTI_PARAMS
        ][:20]
        for point in points:
            baseline = await self.inject(point, point.baseline_value or "metavision")
            if baseline.status == 0:
                continue
            for payload, expected in SSTI_PAYLOADS:
                resp = await self.inject(point, payload)
                if resp.status == 0 or expected not in resp.text:
                    continue
                if expected in baseline.text:
                    continue
                if payload in resp.text:
                    # Reflejado sin evaluar: no hay inyeccion.
                    continue
                findings.append(
                    self.finding(
                        title="Server-Side Template Injection",
                        severity=Severity.CRITICAL,
                        url=resp.url,
                        method=point.method,
                        parameter=point.param,
                        payload=payload,
                        description=(
                            f"El motor de plantillas evaluo '{payload}' y devolvio "
                            f"'{expected}', lo que confirma ejecucion de expresiones "
                            "en el servidor."
                        ),
                        impact=(
                            "Compromiso total del servidor: lectura de variables, "
                            "RCE mediante cadenas de objetos del motor."
                        ),
                        remediation=(
                            "No concatenar entrada del usuario en plantillas; usar "
                            "variables/contexto y sandbox del motor."
                        ),
                        poc=self.curl_for(point, payload),
                        confidence=Confidence.CERTAIN,
                        evidence=[baseline.exchange, resp.exchange],
                        cwe="CWE-1336",
                        owasp="A03:2021 Injection",
                        tags=["ssti", "rce"],
                    )
                )
                break
        return findings
