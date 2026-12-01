"""Modelos de datos compartidos por todo el escaner."""

from __future__ import annotations

import hashlib
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any
from urllib.parse import urlsplit


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


#: Orden de presentacion (0 = mas grave).
SEVERITY_ORDER: dict[str, int] = {
    s.value: i
    for i, s in enumerate(
        [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
    )
}

SEVERITY_LABEL: dict[str, str] = {
    "critical": "Critica",
    "high": "Alta",
    "medium": "Media",
    "low": "Baja",
    "info": "Informativa",
}

#: CVSS aproximado usado en los informes cuando el modulo no aporta uno.
SEVERITY_CVSS: dict[str, float] = {
    "critical": 9.8,
    "high": 8.1,
    "medium": 5.4,
    "low": 3.1,
    "info": 0.0,
}

#: Peso del hallazgo para el calculo del riesgo global (0-100).
SEVERITY_WEIGHT: dict[str, int] = {
    "critical": 45,
    "high": 22,
    "medium": 9,
    "low": 3,
    "info": 0,
}


class Confidence(str, Enum):
    CERTAIN = "certain"
    FIRM = "firm"
    TENTATIVE = "tentative"


CONFIDENCE_LABEL: dict[str, str] = {
    "certain": "Confirmada",
    "firm": "Alta",
    "tentative": "Posible",
}


@dataclass
class HttpExchange:
    """Evidencia cruda de una peticion/respuesta (base del PoC)."""

    method: str
    url: str
    status: int
    elapsed_ms: float = 0.0
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: str | None = None
    response_headers: dict[str, str] = field(default_factory=dict)
    response_excerpt: str = ""
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "url": self.url,
            "status": self.status,
            "elapsed_ms": round(self.elapsed_ms, 1),
            "request_headers": dict(self.request_headers),
            "request_body": self.request_body,
            "response_headers": dict(self.response_headers),
            "response_excerpt": self.response_excerpt,
            "error": self.error,
        }


@dataclass
class Finding:
    """Vulnerabilidad (o configuracion debil) detectada."""

    title: str
    severity: Severity
    module: str
    url: str
    description: str
    confidence: Confidence = Confidence.FIRM
    method: str = "GET"
    parameter: str | None = None
    payload: str | None = None
    impact: str = ""
    remediation: str = ""
    poc: str = ""
    evidence: list[HttpExchange] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    cwe: str = ""
    owasp: str = ""
    cvss: float = 0.0
    tags: list[str] = field(default_factory=list)
    screenshots: list[str] = field(default_factory=list)

    @property
    def severity_value(self) -> str:
        return self.severity.value if isinstance(self.severity, Severity) else str(self.severity)

    def fingerprint(self) -> str:
        """Identidad estable para deduplicar variantes del mismo hallazgo."""
        parts = urlsplit(self.url)
        raw = "|".join(
            [
                self.module,
                self.method.upper(),
                parts.netloc.lower(),
                parts.path or "/",
                self.parameter or "",
                self.title,
            ]
        )
        return hashlib.sha1(raw.encode("utf-8", "replace")).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        sev = self.severity_value
        return {
            "id": self.fingerprint(),
            "title": self.title,
            "severity": sev,
            "severity_label": SEVERITY_LABEL.get(sev, sev),
            "confidence": self.confidence.value
            if isinstance(self.confidence, Confidence)
            else str(self.confidence),
            "confidence_label": CONFIDENCE_LABEL.get(
                self.confidence.value
                if isinstance(self.confidence, Confidence)
                else str(self.confidence),
                "",
            ),
            "module": self.module,
            "url": self.url,
            "method": self.method.upper(),
            "parameter": self.parameter,
            "payload": self.payload,
            "description": self.description,
            "impact": self.impact,
            "remediation": self.remediation,
            "poc": self.poc,
            "evidence": [e.to_dict() for e in self.evidence],
            "references": list(self.references),
            "cwe": self.cwe,
            "owasp": self.owasp,
            "cvss": self.cvss or SEVERITY_CVSS.get(sev, 0.0),
            "tags": list(self.tags),
            "screenshots": list(self.screenshots),
        }


@dataclass
class InputField:
    name: str
    value: str = ""
    type: str = "text"


@dataclass
class FormSpec:
    action: str
    method: str = "GET"
    inputs: list[InputField] = field(default_factory=list)
    source_url: str = ""
    enctype: str = "application/x-www-form-urlencoded"

    def field_names(self) -> list[str]:
        return [i.name for i in self.inputs if i.name]


@dataclass
class AttackPoint:
    """Punto de inyeccion: un parametro concreto de una peticion."""

    url: str
    method: str
    param: str
    location: str = "query"  # query | form | path | json
    form: FormSpec | None = None
    baseline_value: str = ""
    json_template: dict[str, Any] | None = None

    def label(self) -> str:
        return f"{self.method.upper()} {self.url} [{self.param}]"


@dataclass
class ScanStats:
    requests: int = 0
    pages: int = 0
    endpoints: int = 0
    attack_points: int = 0
    modules: int = 0
    duration_s: float = 0.0
    started_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "requests": self.requests,
            "pages": self.pages,
            "endpoints": self.endpoints,
            "attack_points": self.attack_points,
            "modules": self.modules,
            "duration_s": round(self.duration_s, 2),
        }


@dataclass
class ScanResult:
    target: str
    profile: str = "normal"
    scan_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    started_at: float = field(default_factory=time.time)
    finished_at: float | None = None
    findings: list[Finding] = field(default_factory=list)
    stats: ScanStats = field(default_factory=ScanStats)
    errors: list[str] = field(default_factory=list)
    technologies: list[str] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        counts = {k: 0 for k in SEVERITY_ORDER}
        for f in self.findings:
            counts[f.severity_value] = counts.get(f.severity_value, 0) + 1
        risk = min(100, sum(SEVERITY_WEIGHT.get(f.severity_value, 0) for f in self.findings))
        return {
            "counts": counts,
            "total": len(self.findings),
            "risk_score": risk,
            "risk_level": _risk_level(risk),
            "duration_s": round(
                (self.finished_at or time.time()) - self.started_at, 2
            ),
        }

    def sorted_findings(self) -> list[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (
                SEVERITY_ORDER.get(f.severity_value, 9),
                SEVERITY_ORDER.get(
                    f.confidence.value
                    if isinstance(f.confidence, Confidence)
                    else str(f.confidence),
                    9,
                ),
                f.module,
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "target": self.target,
            "profile": self.profile,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "summary": self.summary(),
            "stats": self.stats.to_dict(),
            "technologies": list(self.technologies),
            "errors": list(self.errors),
            "findings": [f.to_dict() for f in self.sorted_findings()],
        }


def _risk_level(score: int) -> str:
    if score >= 70:
        return "critico"
    if score >= 40:
        return "alto"
    if score >= 18:
        return "medio"
    if score > 0:
        return "bajo"
    return "limpio"
