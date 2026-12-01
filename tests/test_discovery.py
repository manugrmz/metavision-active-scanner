"""Descubrimiento de contenido con wordlist."""

from __future__ import annotations

import asyncio

from metavision.engine import ScanOptions, Scanner


def test_wordlist_encuentra_admin(lab_url):
    options = ScanOptions.from_dict(
        {
            "target": lab_url,
            "profile": "safe",
            "authorized": True,
            "allow_private": True,
            "rps": 0,
            "time_based": False,
            "oob": False,
            "max_pages": 3,
            "max_depth": 1,
            "modules": ["discovery"],
            "wordlist": "common",
            "wordlist_limit": 40,
        }
    )
    result = asyncio.run(Scanner(options).run())
    urls = [f.url for f in result.findings if f.module == "discovery"]
    assert any(url.rstrip("/").endswith("/admin") for url in urls), urls
    # Las rutas inexistentes no deben generar ruido.
    assert len(urls) < 40
