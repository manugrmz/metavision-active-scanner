"""Fingerprinting de tecnologias y versiones desactualizadas."""

from __future__ import annotations

import re

from ..models import Confidence, Finding, Severity
from ..utils import header_get
from .base import Module

#: (nombre, regex sobre cabeceras+cuerpo)
SIGNATURES: list[tuple[str, str]] = [
    ("WordPress", r"wp-content|wp-includes|/wp-json/"),
    ("Drupal", r"Drupal\.settings|sites/default/files|drupal"),
    ("Joomla", r"/media/jui/|option=com_"),
    ("Next.js", r"__NEXT_DATA__|_next/static"),
    ("React", r"data-reactroot|react\.production|__REACT_DEVTOOLS"),
    ("Vue.js", r"data-v-[0-9a-f]{6,}|__VUE__|vue\.runtime"),
    ("Angular", r"ng-version=|ng-app=|angular\.min\.js"),
    ("jQuery", r"jquery(?:-|\.)(\d+\.\d+\.\d+)"),
    ("Bootstrap", r"bootstrap(?:\.min)?\.(?:css|js)"),
    ("Laravel", r"laravel_session|Laravel"),
    ("Django", r"csrftoken=|__admin_media_prefix__"),
    ("Flask/Werkzeug", r"Werkzeug|session=eyJ"),
    ("FastAPI", r"FastAPI|uvicorn|python-fastapi"),
    ("Spring Boot", r"Whitelabel Error Page|X-Application-Context"),
    ("ASP.NET", r"ASP\.NET|__VIEWSTATE|X-AspNet-Version"),
    ("PHP", r"PHPSESSID|X-Powered-By:\s*PHP"),
    ("Nginx", r"nginx"),
    ("Apache httpd", r"Apache/"),
    ("IIS", r"Microsoft-IIS"),
    ("Cloudflare", r"cloudflare|__cf_bm|cf-ray"),
    ("GraphQL", r"graphql|__schema"),
]

#: (producto, version minima recomendada)
OUTDATED: dict[str, tuple[int, ...]] = {
    "nginx": (1, 24, 0),
    "apache": (2, 4, 59),
    "php": (8, 2, 0),
    "jquery": (3, 5, 0),
    "openssl": (3, 0, 0),
}

_VERSION_IN_TEXT = re.compile(r"(?i)\b(nginx|apache|php|jquery|openssl)[/\s-]?(\d+(?:\.\d+){1,3})")


class TechModule(Module):
    name = "tech"
    title = "Tecnologias y versiones"

    async def run(self) -> list[Finding]:
        resp = await self.client.get(self.ctx.target, follow_redirects=True)
        if resp.status == 0:
            return []
        haystack = " ".join(
            [
                str(resp.headers),
                resp.text[:120_000],
            ]
        )
        detected: list[str] = []
        findings: list[Finding] = []
        for name, pattern in SIGNATURES:
            if re.search(pattern, haystack, re.IGNORECASE):
                detected.append(name)

        # Probes tipicos de CMS/frameworks.
        for probe, name in (
            ("/wp-login.php", "WordPress"),
            ("/administrator/", "Joomla"),
            ("/user/login", "Drupal"),
            ("/actuator", "Spring Boot"),
        ):
            if name in detected:
                continue
            probe_resp = await self.client.get(self._abs(probe))
            if probe_resp.status in (200, 401, 403) and name.lower()[:6] in probe_resp.text.lower():
                detected.append(name)

        self.ctx.technologies = sorted(set(detected))
        if detected:
            findings.append(
                self.finding(
                    title="Tecnologias identificadas",
                    severity=Severity.INFO,
                    url=self.ctx.target,
                    description="Stack detectado: " + ", ".join(self.ctx.technologies),
                    remediation=(
                        "Ocultar banners y versiones no frena un ataque, pero "
                        "reduce el ruido de reconocimiento. Mantener el stack "
                        "actualizado es la medida real."
                    ),
                    confidence=Confidence.FIRM,
                    evidence=[resp.exchange],
                    tags=["recon", "fingerprinting"],
                )
            )

        for product, match in _VERSION_IN_TEXT.finditer(haystack):
            version = tuple(int(p) for p in match.group(2).split("."))
            product = match.group(1).lower()
            minimum = OUTDATED.get(product)
            if minimum and version < minimum:
                findings.append(
                    self.finding(
                        title=f"Version potencialmente desactualizada: {product} {match.group(2)}",
                        severity=Severity.MEDIUM,
                        url=self.ctx.target,
                        payload=match.group(0),
                        description=(
                            f"Se detecto {product} {match.group(2)}; la rama "
                            f"recomendada es >= {'.'.join(map(str, minimum))}. "
                            "Las versiones antiguas acumulan CVEs explotables."
                        ),
                        remediation="Actualizar a la ultima version estable soportada.",
                        confidence=Confidence.TENTATIVE,
                        evidence=[resp.exchange],
                        cwe="CWE-1104",
                        tags=["recon", "desactualizado"],
                    )
                )
        return findings

    def _abs(self, path: str) -> str:
        base = self.ctx.target.rstrip("/")
        return base + path
