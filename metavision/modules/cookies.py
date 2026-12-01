"""Analisis de cookies: flags de seguridad y ambito."""

from __future__ import annotations

from ..models import Confidence, Finding, Severity
from .base import Module

_SESSION_HINTS = ("session", "sess", "auth", "token", "jwt", "sid", "login")


class CookiesModule(Module):
    name = "cookies"
    title = "Cookies y sesion"

    async def run(self) -> list[Finding]:
        resp = await self.client.get(self.ctx.target, follow_redirects=True)
        if resp.status == 0:
            return []
        is_https = self.ctx.target.lower().startswith("https://")
        findings: list[Finding] = []
        seen: set[str] = set()

        for raw in resp.header_values("set-cookie"):
            name, value, attrs = _parse_cookie(raw)
            if not name or name in seen:
                continue
            seen.add(name)
            low_attrs = {k.lower() for k in attrs}
            is_session = any(h in name.lower() for h in _SESSION_HINTS)
            severity = Severity.MEDIUM if is_session else Severity.LOW
            issues: list[str] = []
            if is_https and "secure" not in low_attrs:
                issues.append("sin flag Secure")
            if "httponly" not in low_attrs:
                issues.append("sin flag HttpOnly")
            if "samesite" not in low_attrs:
                issues.append("sin SameSite")
            if not issues:
                continue
            findings.append(
                self.finding(
                    title=f"Cookie '{name}' sin atributos de seguridad",
                    severity=severity if is_session else Severity.LOW,
                    url=self.ctx.target,
                    parameter=name,
                    payload=raw.split(";")[0],
                    description=(
                        f"La cookie '{name}' se emite {' y '.join(issues)}. "
                        "Un XSS podria leerla (sin HttpOnly) o enviarse por "
                        "canales no cifrados (sin Secure), y no hay proteccion "
                        "SameSite frente a peticiones cruzadas."
                    ),
                    remediation=(
                        "Emitir cookies de sesion con 'Secure; HttpOnly; "
                        "SameSite=Lax' (o Strict) y un prefijo __Host-."
                    ),
                    confidence=Confidence.CERTAIN,
                    evidence=[resp.exchange],
                    cwe="CWE-1004",
                    owasp="A05:2021 Security Misconfiguration",
                    tags=["sesion", "configuracion"],
                )
            )
        return findings


def _parse_cookie(raw: str) -> tuple[str, str, dict[str, str]]:
    parts = [p.strip() for p in raw.split(";") if p.strip()]
    if not parts:
        return "", "", {}
    name, _, value = parts[0].partition("=")
    attrs: dict[str, str] = {}
    for part in parts[1:]:
        key, _, val = part.partition("=")
        attrs[key.strip()] = val.strip()
    return name.strip(), value, attrs
