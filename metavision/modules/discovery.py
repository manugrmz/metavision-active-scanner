"""Descubrimiento de contenido con wordlist y calibracion de soft-404."""

from __future__ import annotations

import re
from pathlib import Path

from ..models import Confidence, Finding, Severity
from ..utils import curl_command, random_token, text_similarity
from .base import Module

_BUILTIN = Path(__file__).resolve().parent.parent / "wordlists" / "common.txt"
_SENSITIVE = re.compile(
    r"(admin|backup|config|debug|internal|private|staging|test|dev|db|dump|secret|panel|console)",
    re.IGNORECASE,
)
_INTERESTING = re.compile(r"(login|admin|api|dashboard|upload|install|setup|console|graphql)", re.IGNORECASE)


class DiscoveryModule(Module):
    name = "discovery"
    title = "Descubrimiento de contenido"

    def __init__(self, ctx) -> None:
        super().__init__(ctx)
        self._calibration = []

    async def run(self) -> list[Finding]:
        words = self._load_words()
        if not words:
            return []
        base = self.ctx.target.rstrip("/") + "/"
        self._calibration = [
            await self.client.get(base + f"metavision-missing-{random_token(4)}.txt")
            for _ in range(2)
        ]
        findings: list[Finding] = []
        tested = 0
        for word in words[: max(1, getattr(self.options, "wordlist_limit", 250))]:
            url = base + word.lstrip("/")
            resp = await self.client.get(url)
            tested += 1
            if resp.status in (0, 400, 404, 405, 429):
                continue
            if self._is_soft_404(resp):
                continue
            if resp.status in (200, 204):
                findings.append(self._found(resp, word))
            elif resp.status in (401, 403):
                findings.append(
                    self.finding(
                        title=f"Recurso existente protegido: /{word}",
                        severity=Severity.INFO,
                        url=resp.url,
                        description=(
                            f"La ruta '/{word}' existe pero requiere autenticacion "
                            f"(HTTP {resp.status}). Confirma si debe ser publica."
                        ),
                        remediation="Revisar la exposicion de la ruta o su proteccion.",
                        poc=curl_command("GET", resp.url),
                        confidence=Confidence.FIRM,
                        evidence=[resp.exchange],
                        cwe="CWE-200",
                        tags=["descubrimiento", "recon"],
                    )
                )
            elif resp.status in (301, 302) and "login" in resp.location.lower():
                findings.append(
                    self.finding(
                        title=f"Redireccion a login en /{word}",
                        severity=Severity.INFO,
                        url=resp.url,
                        description=(
                            f"La ruta '/{word}' redirige al login: existe una "
                            "funcionalidad protegida que conviene revisar."
                        ),
                        remediation="Confirmar que la proteccion es la prevista.",
                        poc=curl_command("GET", resp.url),
                        confidence=Confidence.FIRM,
                        evidence=[resp.exchange],
                        tags=["descubrimiento", "recon"],
                    )
                )
            if len(findings) >= 30:
                break
        self.ctx.log(f"discovery: {tested} rutas probadas, {len(findings)} hallazgos")
        return findings

    def _load_words(self) -> list[str]:
        source = getattr(self.options, "wordlist", None)
        if not source:
            return []
        if str(source).lower() in ("common", "builtin", "default"):
            path = _BUILTIN
        else:
            path = Path(str(source))
        if not path.is_file():
            self.ctx.log(f"discovery: wordlist no encontrada ({source})")
            return []
        words: list[str] = []
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                words.append(line)
        return list(dict.fromkeys(words))

    def _is_soft_404(self, resp) -> bool:
        if resp.status != 200:
            return False
        for calibration in self._calibration:
            if calibration.status != 200:
                continue
            if text_similarity(resp.text, calibration.text) > 0.985:
                return True
        return False

    def _found(self, resp, word: str) -> Finding:
        body = resp.text or ""
        if "Index of /" in body or "Directory listing for" in body:
            severity = Severity.MEDIUM
            title = f"Listado de directorios en /{word}"
            description = (
                "El servidor muestra el contenido del directorio, lo que revela "
                "ficheros internos y facilita el reconocimiento."
            )
            remediation = "Deshabilitar autoindex y devolver 404/403."
            cwe = "CWE-548"
        elif _SENSITIVE.search(word):
            severity = Severity.LOW
            title = f"Ruta sensible descubierta: /{word}"
            description = (
                f"La ruta '/{word}' responde HTTP {resp.status} y por su nombre "
                "puede exponer administracion, backups o configuracion."
            )
            remediation = "Restringir por IP/autenticacion o eliminar la ruta."
            cwe = "CWE-200"
        elif _INTERESTING.search(word):
            severity = Severity.INFO
            title = f"Ruta de interes descubierta: /{word}"
            description = (
                f"La ruta '/{word}' responde HTTP {resp.status}; revisar si debe "
                "ser publica y si requiere autenticacion."
            )
            remediation = "Confirmar la exposicion y proteger si procede."
            cwe = "CWE-200"
        else:
            severity = Severity.INFO
            title = f"Ruta descubierta: /{word}"
            description = f"La ruta '/{word}' existe (HTTP {resp.status})."
            remediation = "Revisar si la ruta debe ser publica."
            cwe = "CWE-200"
        return self.finding(
            title=title,
            severity=severity,
            url=resp.url,
            description=description,
            remediation=remediation,
            poc=curl_command("GET", resp.url),
            confidence=Confidence.CERTAIN,
            evidence=[resp.exchange],
            cwe=cwe,
            tags=["descubrimiento", "recon"],
        )
