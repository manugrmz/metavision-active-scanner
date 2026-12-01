"""Inyeccion SQL: error, booleana y basada en tiempo (no destructiva)."""

from __future__ import annotations

import re

from ..models import Confidence, Finding, Severity
from ..payloads import (
    SQLI_PARAMS,
    SQL_ERROR_RE,
    sql_boolean_pairs,
    sql_error_payloads,
    sql_time_payloads,
)
from ..utils import curl_command, set_query_param, text_similarity
from .base import Module

_ERROR = re.compile(SQL_ERROR_RE, re.IGNORECASE)
_IDISH = {"id", "uid", "pid", "cid", "order", "sort", "page", "category", "item", "product"}


class SQLiModule(Module):
    name = "sqli"
    title = "Inyeccion SQL"

    def __init__(self, ctx) -> None:
        super().__init__(ctx)
        self._time_budget = 4

    async def run(self) -> list[Finding]:
        points = self._candidates()[:30]
        findings: list[Finding] = []
        for point in points:
            finding = await self._check_error(point)
            if finding is None:
                finding = await self._check_boolean(point)
            if finding is None:
                finding = await self._check_time(point)
            if finding is not None:
                findings.append(finding)
        return findings

    # ------------------------------------------------------------ candidatos
    def _candidates(self):
        points = []
        for point in self.ctx.attack_points:
            value = point.baseline_value or ""
            if point.param.lower() in SQLI_PARAMS or value.strip().isdigit():
                points.append(point)
        return points

    # --------------------------------------------------------------- pruebas
    async def _check_error(self, point) -> Finding | None:
        value = point.baseline_value or "1"
        for payload in sql_error_payloads(value)[:3]:
            resp = await self.inject(point, payload)
            if resp.status == 0:
                continue
            match = _ERROR.search(resp.text)
            if not match:
                continue
            return self.finding(
                title="Inyeccion SQL (error-based)",
                severity=Severity.CRITICAL,
                url=resp.url,
                method=point.method,
                parameter=point.param,
                payload=payload,
                description=(
                    "El motor de base de datos devuelve un error de sintaxis al "
                    f"inyectar comillas. Mensaje: {match.group(0)[:200]!r}"
                ),
                impact=(
                    "Lectura/modificacion de datos, bypass de autenticacion y, "
                    "segun permisos, ejecucion de comandos en el host."
                ),
                remediation=(
                    "Usar consultas parametrizadas (prepared statements), ORM "
                    "correctamente parametrizado y errores genericos."
                ),
                poc=curl_command(
                    "GET",
                    set_query_param(point.url, point.param, payload),
                ) + f"\n# sqlmap: sqlmap -u {point.url!r} -p {point.param} --batch",
                confidence=Confidence.CERTAIN,
                evidence=[resp.exchange],
                cwe="CWE-89",
                owasp="A03:2021 Injection",
                tags=["sqli", "inyeccion"],
            )
        return None

    async def _check_boolean(self, point) -> Finding | None:
        value = point.baseline_value or "1"
        baseline = await self.inject(point, value)
        if baseline.status == 0:
            return None
        for true_payload, false_payload in sql_boolean_pairs(value):
            resp_true = await self.inject(point, true_payload)
            resp_false = await self.inject(point, false_payload)
            if resp_true.status == 0 or resp_false.status == 0:
                continue
            if resp_true.status != baseline.status:
                continue
            sim_true = text_similarity(baseline.text, resp_true.text)
            sim_false = text_similarity(baseline.text, resp_false.text)
            if sim_true >= 0.90 and sim_false <= 0.85 and (sim_true - sim_false) >= 0.08:
                return self.finding(
                    title="Inyeccion SQL (boolean-based blind)",
                    severity=Severity.HIGH,
                    url=resp_true.url,
                    method=point.method,
                    parameter=point.param,
                    payload=f"{true_payload}  vs  {false_payload}",
                    description=(
                        "La respuesta cambia de forma consistente entre una "
                        "condicion verdadera y una falsa, lo que permite extraer "
                        "datos bit a bit sin ver errores."
                    ),
                    remediation=(
                        "Parametrizar todas las consultas y unificar respuestas "
                        "para no filtrar la evaluacion de la condicion."
                    ),
                    poc=self.curl_for(point, true_payload)
                    + "\n"
                    + self.curl_for(point, false_payload),
                    confidence=Confidence.FIRM,
                    evidence=[resp_true.exchange, resp_false.exchange],
                    cwe="CWE-89",
                    owasp="A03:2021 Injection",
                    tags=["sqli", "blind"],
                )
        return None

    async def _check_time(self, point) -> Finding | None:
        if not getattr(self.options, "time_based", True) or self._time_budget <= 0:
            return None
        param = point.param.lower()
        if param not in _IDISH and not (point.baseline_value or "").strip().isdigit():
            return None
        self._time_budget -= 1
        value = point.baseline_value or "1"
        payloads = sql_time_payloads(value)
        for payload, delay in (payloads[0], payloads[2], payloads[3]):
            resp = await self.inject(point, payload, timeout=max(12.0, delay + 8))
            if resp.status == 0:
                continue
            if resp.elapsed_ms < (delay * 1000 * 0.75):
                continue
            # Confirmacion con un payload de otra familia (evita lentitud puntual).
            confirm = await self.inject(point, payloads[4][0], timeout=15)
            if confirm.status == 0 or confirm.elapsed_ms < (delay * 1000 * 0.75):
                continue
            return self.finding(
                title="Inyeccion SQL (time-based blind)",
                severity=Severity.HIGH,
                url=resp.url,
                method=point.method,
                parameter=point.param,
                payload=payload,
                description=(
                    f"El servidor tarda {resp.elapsed_ms/1000:.1f}s (frente a "
                    "menos de 1s normal) al ejecutar una espera SQL, confirmando "
                    "inyeccion ciega."
                ),
                remediation=(
                    "Parametrizar consultas, limitar el tiempo de ejecucion y "
                    "monitorizar consultas anormalmente lentas."
                ),
                poc=self.curl_for(point, payload),
                confidence=Confidence.FIRM,
                evidence=[resp.exchange, confirm.exchange],
                cwe="CWE-89",
                owasp="A03:2021 Injection",
                tags=["sqli", "blind", "time-based"],
            )
        return None
