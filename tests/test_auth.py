"""Escaneo autenticado: login macro y sesion persistente."""

from __future__ import annotations

import asyncio

from metavision.engine import ScanOptions, Scanner


def _options(lab_url: str, **overrides) -> ScanOptions:
    data = {
        "target": lab_url,
        "profile": "safe",
        "authorized": True,
        "allow_private": True,
        "rps": 0,
        "time_based": False,
        "oob": False,
        "max_pages": 20,
        "max_depth": 2,
        "modules": ["xss"],
    }
    data.update(overrides)
    return ScanOptions.from_dict(data)


def test_login_habilita_zona_privada(lab_url):
    options = _options(
        lab_url,
        login_url=lab_url + "/auth/login",
        login_data={"user": "admin", "password": "secreto"},
        login_check="Sesion iniciada",
    )
    result = asyncio.run(Scanner(options).run())
    private = [f for f in result.findings if f.module == "xss" and "/private" in f.url]
    assert private, f"sin XSS autenticado. Errores: {result.errors}"
    assert not any(error.startswith("login:") for error in result.errors)


def test_login_fallido_se_reporta(lab_url):
    options = _options(
        lab_url,
        modules=["headers"],
        login_url=lab_url + "/auth/login",
        login_data={"user": "admin", "password": "incorrecta"},
    )
    result = asyncio.run(Scanner(options).run())
    assert any("login: no confirmado" in error for error in result.errors)


def test_login_json(lab_url):
    # El laboratorio usa formulario, pero el motor debe enviar JSON sin romperse.
    options = _options(
        lab_url,
        modules=["headers"],
        login_url=lab_url + "/api/search",
        login_json={"q": "hola"},
        login_check="Resultados API",
    )
    result = asyncio.run(Scanner(options).run())
    assert not any(error.startswith("login:") for error in result.errors)
