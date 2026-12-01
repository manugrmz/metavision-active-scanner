"""Cabeceras de seguridad ausentes o debiles y fuga de versiones."""

from __future__ import annotations

import re

from ..models import Confidence, Finding, Severity
from ..utils import header_get
from .base import Module

#: (cabecera, severidad si falta, descripcion, remediacion)
SECURITY_HEADERS = [
    (
        "content-security-policy",
        Severity.LOW,
        "Sin Content-Security-Policy: el navegador no restringe el origen de "
        "scripts, estilos ni frames, lo que amplifica cualquier XSS.",
        "Definir una CSP restrictiva basada en nonces o hashes y sin "
        "'unsafe-inline'.",
    ),
    (
        "strict-transport-security",
        Severity.LOW,
        "Sin Strict-Transport-Security (HSTS): la primera peticion puede "
        "interceptarse y degradarse a HTTP (SSL stripping).",
        "Activar HSTS con max-age >= 31536000 e includeSubDomains.",
    ),
    (
        "x-content-type-options",
        Severity.LOW,
        "Sin X-Content-Type-Options: el navegador puede interpretar "
        "respuestas como un tipo distinto (MIME sniffing).",
        "Anadir 'X-Content-Type-Options: nosniff'.",
    ),
    (
        "x-frame-options",
        Severity.LOW,
        "Sin X-Frame-Options ni frame-ancestors: la pagina puede embeberse "
        "en un iframe de terceros y ser victima de clickjacking.",
        "Usar 'X-Frame-Options: DENY' o CSP frame-ancestors 'none'.",
    ),
    (
        "referrer-policy",
        Severity.INFO,
        "Sin Referrer-Policy: las URLs con datos sensibles pueden filtrarse "
        "al navegar a terceros.",
        "Usar 'Referrer-Policy: strict-origin-when-cross-origin'.",
    ),
    (
        "permissions-policy",
        Severity.INFO,
        "Sin Permissions-Policy: el navegador expone APIs (camara, "
        "geolocalizacion, microfono) sin restriccion explicita.",
        "Deshabilitar las features no usadas.",
    ),
    (
        "cross-origin-opener-policy",
        Severity.INFO,
        "Sin Cross-Origin-Opener-Policy: la pagina comparte contexto de "
        "navegacion con ventanas de terceros.",
        "Anadir 'Cross-Origin-Opener-Policy: same-origin'.",
    ),
]

_VERSION_RE = re.compile(r"(\d+(?:\.\d+)+)")


class HeadersModule(Module):
    name = "headers"
    title = "Cabeceras de seguridad"

    async def run(self) -> list[Finding]:
        resp = await self.client.get(self.ctx.target, follow_redirects=True)
        if resp.status == 0:
            return []
        headers = resp.headers
        findings: list[Finding] = []
        is_https = self.ctx.target.lower().startswith("https://")

        for name, severity, description, remediation in SECURITY_HEADERS:
            if name == "strict-transport-security" and not is_https:
                continue
            value = header_get(headers, name)
            if value:
                if name == "content-security-policy":
                    findings.extend(self._check_csp(resp, value))
                continue
            findings.append(
                self.finding(
                    title=f"Cabecera {name} ausente",
                    severity=severity,
                    url=self.ctx.target,
                    description=description,
                    remediation=remediation,
                    confidence=Confidence.CERTAIN,
                    evidence=[resp.exchange],
                    cwe="CWE-693",
                    owasp="A05:2021 Security Misconfiguration",
                    tags=["recon", "configuracion"],
                )
            )

        server = header_get(headers, "server")
        if server and _VERSION_RE.search(server):
            findings.append(
                self.finding(
                    title=f"Fuga de version en cabecera Server ({server})",
                    severity=Severity.LOW,
                    url=self.ctx.target,
                    description=(
                        "El servidor revela su producto y version, lo que "
                        "facilita buscar exploits conocidos para esa build."
                    ),
                    payload=server,
                    remediation=(
                        "Emitir una cabecera Server generica o vacia y mantener "
                        "el software parcheado."
                    ),
                    confidence=Confidence.CERTAIN,
                    evidence=[resp.exchange],
                    cwe="CWE-200",
                    tags=["recon", "fingerprinting"],
                )
            )

        powered = header_get(headers, "x-powered-by")
        if powered:
            findings.append(
                self.finding(
                    title=f"Cabecera X-Powered-By expuesta ({powered})",
                    severity=Severity.INFO,
                    url=self.ctx.target,
                    description=(
                        "La tecnologia del backend se anuncia en cada respuesta "
                        "e identifica el stack a un atacante."
                    ),
                    payload=powered,
                    remediation="Desactivar 'X-Powered-By' en el servidor.",
                    confidence=Confidence.CERTAIN,
                    evidence=[resp.exchange],
                    cwe="CWE-200",
                    tags=["recon", "fingerprinting"],
                )
            )
        return findings

    def _check_csp(self, resp, value: str) -> list[Finding]:
        findings: list[Finding] = []
        weak = [token for token in ("unsafe-inline", "unsafe-eval", "*") if token in value]
        if weak:
            findings.append(
                self.finding(
                    title="Content-Security-Policy debil",
                    severity=Severity.LOW,
                    url=self.ctx.target,
                    description=(
                        "La CSP contiene directivas permisivas "
                        f"({', '.join(weak)}) que reducen su eficacia frente a XSS."
                    ),
                    payload=value,
                    remediation=(
                        "Eliminar 'unsafe-inline'/'unsafe-eval' y restringir "
                        "los origenes permitidos."
                    ),
                    confidence=Confidence.CERTAIN,
                    evidence=[resp.exchange],
                    cwe="CWE-693",
                    tags=["recon", "configuracion"],
                )
            )
        if "frame-ancestors" not in value and not header_get(resp.headers, "x-frame-options"):
            findings.append(
                self.finding(
                    title="CSP sin frame-ancestors",
                    severity=Severity.LOW,
                    url=self.ctx.target,
                    description=(
                        "La CSP no define frame-ancestors y no hay "
                        "X-Frame-Options: la pagina es embebible."
                    ),
                    payload=value,
                    remediation="Anadir frame-ancestors 'none' a la CSP.",
                    confidence=Confidence.CERTAIN,
                    evidence=[resp.exchange],
                    cwe="CWE-1021",
                    tags=["recon", "clickjacking"],
                )
            )
        return findings
