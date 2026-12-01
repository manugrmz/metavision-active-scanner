"""Pruebas de generacion de informes."""

from __future__ import annotations

from metavision.models import Confidence, Finding, HttpExchange, ScanResult, Severity
from metavision.report import to_html, to_json, to_markdown


def _resultado() -> ScanResult:
    exchange = HttpExchange(
        method="GET",
        url="https://example.com/?q=<script>",
        status=200,
        request_headers={"User-Agent": "METAVISION"},
        response_excerpt="<script>alert(1)</script>",
    )
    finding = Finding(
        title="XSS reflejado",
        severity=Severity.HIGH,
        module="xss",
        url="https://example.com/?q=<script>",
        description="Payload <script>alert(1)</script> reflejado",
        parameter="q",
        payload="<script>alert(1)</script>",
        poc="curl -i 'https://example.com/?q=x'",
        evidence=[exchange],
        confidence=Confidence.CERTAIN,
        cwe="CWE-79",
    )
    result = ScanResult(target="https://example.com", findings=[finding])
    result.finished_at = result.started_at + 12.5
    result.stats.requests = 42
    return result


def test_json_estructura():
    data = to_json(_resultado())
    assert '"scan_id"' in data
    assert '"findings"' in data
    assert '"risk_score"' in data


def test_markdown_contiene_titulo():
    md = to_markdown(_resultado())
    assert "# Informe de escaneo" in md
    assert "XSS reflejado" in md
    assert "CWE-79" in md


def test_html_escapa_payloads():
    html = to_html(_resultado())
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
    assert "XSS reflejado" in html
