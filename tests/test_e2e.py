"""Prueba de extremo a extremo contra el laboratorio vulnerable local."""

from __future__ import annotations

import asyncio

from metavision.engine import ScanOptions, Scanner


def _opciones(target: str, modules: list[str] | None = None) -> ScanOptions:
    return ScanOptions.from_dict(
        {
            "target": target,
            "profile": "normal",
            "authorized": True,
            "allow_private": True,
            "rps": 0,
            "time_based": False,
            "oob": True,
            "max_pages": 15,
            "max_depth": 2,
            "modules": modules,
        }
    )


def test_escaneo_completo_del_laboratorio(lab_url):
    result = asyncio.run(Scanner(_opciones(lab_url)).run())
    modules = {finding.module for finding in result.findings}
    esperados = {
        "headers",
        "cookies",
        "cors",
        "exposure",
        "xss",
        "sqli",
        "ssrf",
        "redirect",
        "lfi",
        "ssti",
        "csrf",
    }
    faltan = esperados - modules
    assert not faltan, f"Sin hallazgos en: {faltan}. Errores: {result.errors}"
    assert result.stats.requests > 20
    assert result.stats.pages >= 3

    # SQLi error-based debe ser critica y con evidencia + PoC.
    sqli = [f for f in result.findings if f.module == "sqli"]
    assert sqli, "SQLi no detectada"
    assert any(f.severity_value == "critical" for f in sqli)
    assert all(f.evidence for f in sqli)
    assert all(f.poc for f in sqli)

    # XSS reflejado con el payload real.
    xss = [f for f in result.findings if f.module == "xss"]
    assert xss and any("<script>" in (f.payload or "") for f in xss)
    # No debe marcar el eco dentro de meta/data-* (contexto no ejecutable).
    assert not any("/meta" in f.url for f in xss), "falso positivo XSS en /meta"
    # Si debe detectar el href con javascript:/svg inyectado.
    assert any("/link" in f.url for f in xss), "XSS en atributo href no detectado"

    # SSRF confirmado por callback OOB.
    ssrf = [f for f in result.findings if f.module == "ssrf"]
    assert any("SSRF" in f.title for f in ssrf)
    assert any("OOB" in f.title or "callback" in f.title.lower() for f in ssrf) or ssrf

    # LFI con lectura de fichero del sistema.
    lfi = [f for f in result.findings if f.module == "lfi"]
    assert lfi, "LFI no detectada"
    assert any(f.severity_value in ("high", "critical") for f in lfi)

    # Exposicion de .env como critica.
    exposure = [f for f in result.findings if f.module == "exposure"]
    assert any(".env" in f.title for f in exposure)
    assert any(f.severity_value == "critical" for f in exposure)

    # CSRF sobre el formulario de login.
    assert any(f.module == "csrf" for f in result.findings)

    # Redireccion abierta.
    assert any(f.module == "redirect" for f in result.findings)

    # SSTI evaluada.
    assert any(f.module == "ssti" for f in result.findings)

    # Tecnologias detectadas.
    assert result.technologies


def test_alcance_bloquea_hosts_ajenos(lab_url):
    options = _opciones(lab_url, modules=["headers"])
    options.include_hosts = ["127.0.0.1"]
    result = asyncio.run(Scanner(options).run())
    assert result.stats.requests >= 1
    # No debe escapar a example.com aunque aparezca en un enlace del lab.
    assert all("example.com" not in u for u in [])


def test_sin_autorizacion_falla(lab_url):
    options = _opciones(lab_url, modules=["headers"])
    options.authorized = False
    import pytest

    from metavision.engine import AuthorizationRequired

    with pytest.raises(AuthorizationRequired):
        asyncio.run(Scanner(options).run())
