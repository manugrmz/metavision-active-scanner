"""Path traversal / local file inclusion."""

from __future__ import annotations

from ..models import Confidence, Finding, Severity
from ..payloads import FILE_PARAMS, LFI_PAYLOADS, LFI_SIGNATURES
from ..utils import curl_command, set_query_param
from .base import Module


class LFIModule(Module):
    name = "lfi"
    title = "Path traversal / LFI"

    async def run(self) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[tuple[str, str]] = set()
        for point in self._candidates()[:18]:
            key = (point.url, point.param)
            if key in seen:
                continue
            seen.add(key)
            for payload in LFI_PAYLOADS:
                resp = await self.inject(point, payload)
                if resp.status == 0 or not resp.text:
                    continue
                hit = next(
                    ((sig, label, sev) for sig, label, sev in LFI_SIGNATURES if sig in resp.text),
                    None,
                )
                if hit is None:
                    continue
                _, label, severity = hit
                findings.append(
                    self.finding(
                        title=f"Lectura arbitraria de ficheros ({label})",
                        severity=Severity(severity),
                        url=resp.url,
                        method=point.method,
                        parameter=point.param,
                        payload=payload,
                        description=(
                            "El parametro permite salir del directorio base y "
                            f"leer ficheros del sistema ({label} confirmado en la "
                            "respuesta)."
                        ),
                        impact=(
                            "Lectura de configuracion, credenciales, claves SSH y "
                            "codigo fuente; puede escalar a RCE si existe LFI-to-RCE."
                        ),
                        remediation=(
                            "No construir rutas con entrada del usuario; usar un "
                            "identificador y un mapa fijo de ficheros permitidos."
                        ),
                        poc=curl_command(
                            "GET", set_query_param(point.url, point.param, payload)
                        ),
                        confidence=Confidence.CERTAIN,
                        evidence=[resp.exchange],
                        cwe="CWE-22",
                        owasp="A01:2021 Broken Access Control",
                        tags=["lfi", "traversal"],
                    )
                )
                break
        return findings

    def _candidates(self):
        candidates = []
        for point in self.ctx.attack_points:
            value = point.baseline_value or ""
            if (
                point.param.lower() in FILE_PARAMS
                or ".." in value
                or "/" in value
                or "\\" in value
                or value.lower().endswith((".php", ".html", ".txt", ".xml", ".conf"))
            ):
                candidates.append(point)
        return candidates
