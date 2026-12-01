"""CSRF: formularios sin token y cookies sin SameSite."""

from __future__ import annotations

import re

from ..models import Confidence, Finding, Severity
from .base import Module

_TOKENS = re.compile(r"(csrf|xsrf|token|nonce|authenticity)", re.IGNORECASE)
_SENSITIVE = re.compile(r"(pass|login|email|account|admin|delete|update|create|transfer|pay)", re.IGNORECASE)


class CSRFModule(Module):
    name = "csrf"
    title = "Cross-Site Request Forgery"

    async def run(self) -> list[Finding]:
        findings: list[Finding] = []
        for form in self.crawl.forms:
            if form.method.upper() != "POST":
                continue
            names = form.field_names()
            if not names:
                continue
            if any(_TOKENS.search(name) for name in names):
                continue
            sensitive = bool(_SENSITIVE.search(form.action)) or any(
                _SENSITIVE.search(name) for name in names
            )
            severity = Severity.MEDIUM if sensitive else Severity.LOW
            findings.append(
                self.finding(
                    title="Formulario POST sin token anti-CSRF",
                    severity=severity,
                    url=form.action,
                    method="POST",
                    description=(
                        "El formulario en "
                        f"{form.source_url} envia {', '.join(names[:8])} sin "
                        "token sincrono y la cookie de sesion no exige SameSite. "
                        "Un sitio atacante puede forzar el envio."
                    ),
                    remediation=(
                        "Anadir un token por sesion (double-submit o sincrono), "
                        "validar Origin/Referer y cookies SameSite=Lax/Strict."
                    ),
                    confidence=Confidence.FIRM,
                    cwe="CWE-352",
                    owasp="A01:2021 Broken Access Control",
                    tags=["csrf", "sesion"],
                )
            )
        return findings
