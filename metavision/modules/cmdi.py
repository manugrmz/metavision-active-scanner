"""Inyeccion de comandos del sistema (time-based y OOB)."""

from __future__ import annotations

import asyncio

from ..models import Confidence, Finding, Severity
from ..payloads import CMD_PARAMS, cmdi_oob_payloads, cmdi_time_payloads, is_command_like
from .base import Module

_HOST_PARAMS = {"ip", "host", "hostname", "domain", "addr", "address", "ping", "dns", "target"}


class CMDiModule(Module):
    name = "cmdi"
    title = "Inyeccion de comandos"

    async def run(self) -> list[Finding]:
        if self.options.profile == "safe":
            return []
        points = self._candidates()[:6]
        findings: list[Finding] = []
        findings.extend(await self._time_phase(points))
        findings.extend(await self._oob_phase(points))
        return findings

    def _candidates(self):
        candidates = []
        for point in self.ctx.attack_points:
            name = point.param.lower()
            if name in CMD_PARAMS or name in _HOST_PARAMS:
                if is_command_like(point.baseline_value or "") or name in _HOST_PARAMS:
                    candidates.append(point)
        return candidates

    async def _time_phase(self, points) -> list[Finding]:
        if not getattr(self.options, "time_based", True):
            return []
        findings: list[Finding] = []
        for point in points[:3]:
            baseline = await self.inject(point, point.baseline_value or "127.0.0.1")
            baseline_ms = max(baseline.elapsed_ms, 200.0)
            for payload, delay in cmdi_time_payloads(point.baseline_value or "127.0.0.1")[:3]:
                resp = await self.inject(point, payload, timeout=delay + 8)
                if resp.status == 0 or resp.elapsed_ms < max(2200.0, delay * 750):
                    continue
                confirm = await self.inject(
                    point, cmdi_time_payloads("x")[3][0], timeout=delay + 8
                )
                if confirm.status == 0 or confirm.elapsed_ms < max(2200.0, delay * 750):
                    continue
                del baseline_ms  # solo informativo
                findings.append(
                    self.finding(
                        title="Inyeccion de comandos (time-based)",
                        severity=Severity.CRITICAL,
                        url=resp.url,
                        method=point.method,
                        parameter=point.param,
                        payload=payload,
                        description=(
                            "El parametro se concatena en una llamada al sistema: "
                            f"el payload provoco una espera de {resp.elapsed_ms/1000:.1f}s "
                            "frente al comportamiento normal."
                        ),
                        impact="Ejecucion remota de comandos con los privilegios del servicio.",
                        remediation=(
                            "Evitar shells; usar APIs del sistema con argumentos "
                            "separados y validacion estricta (allowlist)."
                        ),
                        poc=self.curl_for(point, payload),
                        confidence=Confidence.FIRM,
                        evidence=[resp.exchange, confirm.exchange],
                        cwe="CWE-78",
                        owasp="A03:2021 Injection",
                        tags=["rce", "cmdi"],
                    )
                )
                break
        return findings

    async def _oob_phase(self, points) -> list[Finding]:
        if self.oob is None or not self.oob.running:
            return []
        pending = []
        for point in points[:4]:
            token = self.oob.token()
            url = self.oob.make_url(token, "/cmdi")
            for payload in cmdi_oob_payloads(point.baseline_value or "x", url)[:3]:
                resp = await self.inject(point, payload)
                pending.append((point, token, url, payload, resp))
        if not pending:
            return []
        hits = await asyncio.gather(
            *(self.oob.wait_for(token, 4.0) for _, token, _, _, _ in pending)
        )
        findings: list[Finding] = []
        seen_tokens: set[str] = set()
        for (point, token, url, payload, resp), hit_list in zip(pending, hits):
            if not hit_list or token in seen_tokens:
                continue
            seen_tokens.add(token)
            findings.append(
                self.finding(
                    title="Inyeccion de comandos (callback OOB)",
                    severity=Severity.CRITICAL,
                    url=resp.url,
                    method=point.method,
                    parameter=point.param,
                    payload=payload,
                    description=(
                        "El servidor ejecuto un comando que contacto con el "
                        f"listener externo ({hit_list[0].remote})."
                    ),
                    remediation="No invocar shells con datos del usuario.",
                    poc=self.curl_for(point, payload),
                    confidence=Confidence.CERTAIN,
                    evidence=[resp.exchange],
                    cwe="CWE-78",
                    owasp="A03:2021 Injection",
                    tags=["rce", "cmdi", "oob"],
                )
            )
        return findings
