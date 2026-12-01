"""Redirecciones abiertas."""

from __future__ import annotations

from ..models import Confidence, Finding, Severity
from ..payloads import REDIRECT_HOST_MARK, REDIRECT_PARAMS, looks_like_url, redirect_payloads
from ..utils import random_token
from .base import Module


class RedirectModule(Module):
    name = "redirect"
    title = "Redirecciones abiertas"

    async def run(self) -> list[Finding]:
        candidates = [
            p
            for p in self.ctx.attack_points
            if p.param.lower() in REDIRECT_PARAMS or looks_like_url(p.baseline_value)
        ][:20]
        findings: list[Finding] = []
        token = random_token(5)
        payloads = redirect_payloads(token)

        for point in candidates:
            for payload in payloads:
                resp = await self.inject(point, payload)
                if resp.status == 0:
                    continue
                location = resp.location
                if not _is_external_redirect(location):
                    continue
                findings.append(
                    self.finding(
                        title="Redireccion abierta",
                        severity=Severity.MEDIUM,
                        url=resp.url,
                        method=point.method,
                        parameter=point.param,
                        payload=payload,
                        description=(
                            "El parametro controla el destino de una redireccion "
                            "sin validar el host, lo que permite phishing sobre el "
                            "dominio legitimo y robo de tokens en el flujo OAuth."
                        ),
                        remediation=(
                            "Validar el destino contra una allowlist de rutas "
                            "internas o exigir rutas relativas que empiecen por '/'."
                        ),
                        poc=self.curl_for(point, payload),
                        confidence=Confidence.CERTAIN,
                        evidence=[resp.exchange],
                        cwe="CWE-601",
                        owasp="A01:2021 Broken Access Control",
                        tags=["redirect", "phishing"],
                    )
                )
                break
        return findings


def _is_external_redirect(location: str) -> bool:
    """Solo acepta redirecciones hacia el dominio canario del escaner."""
    return bool(location) and REDIRECT_HOST_MARK in location
