"""Navegador real: confirmacion de XSS, capturas y PDF."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from metavision.browser import BrowserEngine
from metavision.engine import ScanOptions, Scanner

pytestmark = pytest.mark.skipif(
    not BrowserEngine.available(), reason="Playwright no instalado"
)


def test_browser_confirma_xss_y_captura(lab_url, tmp_path):
    options = ScanOptions.from_dict(
        {
            "target": lab_url,
            "profile": "safe",
            "authorized": True,
            "allow_private": True,
            "rps": 0,
            "time_based": False,
            "oob": False,
            "max_pages": 8,
            "max_depth": 1,
            "modules": ["xss"],
            "browser": True,
            "screenshots": True,
            "media_dir": str(tmp_path),
        }
    )
    result = asyncio.run(Scanner(options).run())
    verified = [
        finding
        for finding in result.findings
        if finding.module == "xss" and "verificado-navegador" in finding.tags
    ]
    assert verified, f"XSS no confirmado en navegador. Errores: {result.errors}"
    shots = [shot for finding in verified for shot in finding.screenshots]
    assert shots, "Sin capturas de evidencia"
    assert all(Path(shot).is_file() for shot in shots)


def test_pdf_de_informe(tmp_path):
    html = tmp_path / "informe.html"
    html.write_text(
        "<html><body><h1>METAVISION</h1><p>Informe de prueba</p></body></html>",
        encoding="utf-8",
    )
    target = tmp_path / "informe.pdf"

    async def scenario() -> bool:
        browser = BrowserEngine(headless=True)
        await browser.start()
        try:
            return await browser.pdf(html.resolve().as_uri(), str(target))
        finally:
            await browser.stop()

    assert asyncio.run(scenario())
    assert target.is_file() and target.stat().st_size > 500
