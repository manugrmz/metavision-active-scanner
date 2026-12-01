"""Pruebas de utilidades y del motor de deduplicacion."""

from __future__ import annotations

from metavision.engine import dedupe
from metavision.models import Confidence, Finding, Severity
from metavision.utils import curl_command, set_query_param, text_similarity


def test_set_query_param_conserva_el_resto():
    url = "https://example.com/search?q=hola&page=2"
    nuevo = set_query_param(url, "q", "<script>")
    assert "page=2" in nuevo
    assert "q=%3Cscript%3E" in nuevo
    assert "q=hola" not in nuevo


def test_set_query_param_anade_si_no_existe():
    nuevo = set_query_param("https://example.com/x?a=1", "b", "2")
    assert "a=1" in nuevo and "b=2" in nuevo


def test_similitud():
    assert text_similarity("abc", "abc") == 1.0
    assert text_similarity("a" * 100, "b" * 100) < 0.2
    assert text_similarity("hola mundo", "hola mundo!") > 0.9


def test_curl_escapa():
    comando = curl_command("GET", "https://example.com/?q=a b")
    assert comando.startswith("curl -i -sS")
    assert "example.com" in comando


def test_dedupe_prioriza_certeza():
    base = dict(
        title="XSS",
        severity=Severity.HIGH,
        module="xss",
        url="https://example.com/?q=x",
        description="d",
        parameter="q",
    )
    firme = Finding(**base, confidence=Confidence.FIRM)
    cierto = Finding(**base, confidence=Confidence.CERTAIN)
    resultado = dedupe([firme, cierto])
    assert len(resultado) == 1
    assert resultado[0].confidence == Confidence.CERTAIN
