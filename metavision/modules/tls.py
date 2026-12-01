"""Inspeccion TLS: certificado, caducidad y version de protocolo."""

from __future__ import annotations

import asyncio
import socket
import ssl
import time
from urllib.parse import urlsplit

from ..models import Confidence, Finding, Severity
from .base import Module


class TLSModule(Module):
    name = "tls"
    title = "TLS y certificado"

    async def run(self) -> list[Finding]:
        parts = urlsplit(self.ctx.target)
        if parts.scheme != "https":
            return []
        host = parts.hostname or ""
        port = parts.port or 443
        try:
            info = await asyncio.to_thread(self._probe, host, port)
        except Exception as exc:  # noqa: BLE001 - el escaneo continua
            self.ctx.log(f"tls: no se pudo inspeccionar {host}:{port}: {exc}")
            return []
        if info.get("error"):
            return [
                self.finding(
                    title="Handshake TLS fallido",
                    severity=Severity.MEDIUM,
                    url=self.ctx.target,
                    description=f"No se pudo completar el handshake TLS: {info['error']}",
                    remediation="Revisar la configuracion TLS del servidor.",
                    confidence=Confidence.TENTATIVE,
                    cwe="CWE-295",
                    tags=["tls"],
                )
            ]

        findings: list[Finding] = []
        days = info.get("days_left")
        if days is not None and days < 0:
            findings.append(
                self.finding(
                    title="Certificado TLS caducado",
                    severity=Severity.HIGH,
                    url=self.ctx.target,
                    description=(
                        f"El certificado expiro hace {abs(int(days))} dias "
                        f"(notAfter={info.get('not_after')})."
                    ),
                    remediation="Renovar el certificado y automatizar la renovacion.",
                    confidence=Confidence.CERTAIN,
                    cwe="CWE-298",
                    tags=["tls"],
                )
            )
        elif days is not None and days < 21:
            findings.append(
                self.finding(
                    title="Certificado TLS proximo a caducar",
                    severity=Severity.LOW,
                    url=self.ctx.target,
                    description=(
                        f"El certificado caduca en {int(days)} dias "
                        f"(notAfter={info.get('not_after')})."
                    ),
                    remediation="Renovar antes de la fecha y monitorizar la caducidad.",
                    confidence=Confidence.CERTAIN,
                    cwe="CWE-298",
                    tags=["tls"],
                )
            )
        if info.get("self_signed"):
            findings.append(
                self.finding(
                    title="Certificado TLS autofirmado",
                    severity=Severity.MEDIUM,
                    url=self.ctx.target,
                    description=(
                        "El emisor y el sujeto del certificado coinciden: los "
                        "clientes no pueden validar la identidad del servidor."
                    ),
                    remediation="Emitir un certificado de una CA publica o interna confiable.",
                    confidence=Confidence.CERTAIN,
                    cwe="CWE-295",
                    tags=["tls"],
                )
            )
        if not info.get("verified", True):
            findings.append(
                self.finding(
                    title="Cadena de certificado no verificable",
                    severity=Severity.MEDIUM,
                    url=self.ctx.target,
                    description=(
                        "La validacion estandar fallo "
                        f"({info.get('verify_error') or 'certificado no confiable'})."
                    ),
                    remediation="Instalar la cadena completa emitida por una CA confiable.",
                    confidence=Confidence.FIRM,
                    cwe="CWE-295",
                    tags=["tls"],
                )
            )
        version = info.get("version") or ""
        if version in ("TLSv1", "TLSv1.1"):
            findings.append(
                self.finding(
                    title=f"Protocolo TLS obsoleto ({version})",
                    severity=Severity.MEDIUM,
                    url=self.ctx.target,
                    description="El servidor negocia TLS 1.0/1.1, con debilidades conocidas.",
                    remediation="Requerir TLS 1.2+ y deshabilitar versiones antiguas.",
                    confidence=Confidence.CERTAIN,
                    cwe="CWE-326",
                    tags=["tls"],
                )
            )
        return findings

    def _probe(self, host: str, port: int) -> dict:
        result: dict = {}
        context = ssl.create_default_context()
        if not self.options.verify_tls:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=8) as sock:
                with context.wrap_socket(sock, server_hostname=host) as tls:
                    result["version"] = tls.version()
                    result["cipher"] = (tls.cipher() or ("",))[0]
                    cert = tls.getpeercert() or {}
                    result["not_after"] = cert.get("notAfter")
                    result["subject"] = _flatten(cert.get("subject"))
                    result["issuer"] = _flatten(cert.get("issuer"))
                    if cert.get("notAfter"):
                        expire = ssl.cert_time_to_seconds(cert["notAfter"])
                        result["days_left"] = (expire - time.time()) / 86400
                    result["self_signed"] = bool(
                        cert.get("subject") and cert.get("subject") == cert.get("issuer")
                    )
            return result
        except ssl.SSLCertVerificationError as exc:
            result["verified"] = False
            result["verify_error"] = str(exc)
        except (ssl.SSLError, socket.timeout, OSError) as exc:
            result["error"] = str(exc)
            return result

        # Reintento sin validacion para obtener los metadatos del certificado.
        insecure = ssl.create_default_context()
        insecure.check_hostname = False
        insecure.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=8) as sock:
                with insecure.wrap_socket(sock, server_hostname=host) as tls:
                    cert = tls.getpeercert() or {}
                    result["version"] = tls.version()
                    result["not_after"] = cert.get("notAfter")
                    result["self_signed"] = bool(
                        cert.get("subject") and cert.get("subject") == cert.get("issuer")
                    )
                    if cert.get("notAfter"):
                        expire = ssl.cert_time_to_seconds(cert["notAfter"])
                        result["days_left"] = (expire - time.time()) / 86400
        except (ssl.SSLError, socket.timeout, OSError):
            pass
        return result


def _flatten(name) -> str:
    if not name:
        return ""
    parts: list[str] = []
    for rdn in name:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts)
