"""CORS: origenes reflejados y credenciales expuestas."""

from __future__ import annotations

from ..models import Confidence, Finding, Severity
from ..utils import header_get, url_path
from .base import Module

EVIL_ORIGIN = "https://metavision-evil.test"


class CorsModule(Module):
    name = "cors"
    title = "Configuracion CORS"

    async def run(self) -> list[Finding]:
        candidates = [self.ctx.target]
        for url in self.ctx.crawl.urls:
            if "/api" in url_path(url) and url not in candidates:
                candidates.append(url)
        findings: list[Finding] = []
        tested: set[str] = set()

        for url in candidates[:12]:
            base_path = url_path(url)
            if base_path in tested:
                continue
            tested.add(base_path)
            for origin in (EVIL_ORIGIN, "null"):
                resp = await self.client.get(url, headers={"Origin": origin})
                if resp.status == 0:
                    continue
                acao = header_get(resp.headers, "access-control-allow-origin")
                acac = header_get(resp.headers, "access-control-allow-credentials").lower()
                if not acao:
                    continue

                reflected = acao.strip() == origin
                wildcard = acao.strip() == "*"
                credentials = acac == "true"

                if reflected and credentials:
                    findings.append(
                        self.finding(
                            title="CORS refleja cualquier origen con credenciales",
                            severity=Severity.HIGH,
                            url=resp.url,
                            payload=origin,
                            description=(
                                "El servidor devuelve 'Access-Control-Allow-Origin' "
                                "igual al Origin del atacante y permite cookies. "
                                "Cualquier web puede leer respuestas autenticadas "
                                "de la victima."
                            ),
                            remediation=(
                                "Validar el Origin contra una allowlist estricta y "
                                "no reflejar valores arbitrarios."
                            ),
                            confidence=Confidence.CERTAIN,
                            evidence=[resp.exchange],
                            cwe="CWE-942",
                            owasp="A05:2021 Security Misconfiguration",
                            tags=["cors", "exfiltracion"],
                        )
                    )
                    break
                if wildcard and credentials:
                    findings.append(
                        self.finding(
                            title="CORS wildcard con credenciales",
                            severity=Severity.HIGH,
                            url=resp.url,
                            description=(
                                "Se combina 'Access-Control-Allow-Origin: *' con "
                                "'Access-Control-Allow-Credentials: true', una "
                                "configuracion inconsistente que algunos clientes "
                                "interpretan de forma peligrosa."
                            ),
                            remediation="Usar origenes explicitos junto a credenciales.",
                            confidence=Confidence.FIRM,
                            evidence=[resp.exchange],
                            cwe="CWE-942",
                            tags=["cors"],
                        )
                    )
                    break
                if acao.strip() == "null":
                    findings.append(
                        self.finding(
                            title="CORS acepta origen 'null'",
                            severity=Severity.MEDIUM,
                            url=resp.url,
                            description=(
                                "Aceptar el origen 'null' permite a sandboxed "
                                "iframes y documentos locales leer respuestas."
                            ),
                            remediation="Rechazar el origen 'null'.",
                            confidence=Confidence.CERTAIN,
                            evidence=[resp.exchange],
                            cwe="CWE-942",
                            tags=["cors"],
                        )
                    )
                    break
        return findings
