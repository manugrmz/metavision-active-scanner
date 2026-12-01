"""OpenAPI como fuente de superficie: path params y bodies JSON."""

from __future__ import annotations

import asyncio

from metavision.engine import ScanOptions, Scanner


def test_openapi_inyecta_path_y_json(lab_url):
    options = ScanOptions.from_dict(
        {
            "target": lab_url,
            "profile": "safe",
            "authorized": True,
            "allow_private": True,
            "rps": 0,
            "time_based": False,
            "oob": False,
            "max_pages": 1,
            "max_depth": 0,
            "modules": ["sqli", "xss"],
            "openapi": lab_url + "/openapi.json",
        }
    )
    result = asyncio.run(Scanner(options).run())
    assert not any(error.startswith("openapi:") for error in result.errors), result.errors

    sqli_urls = [f.url for f in result.findings if f.module == "sqli"]
    assert any("/item/" in url for url in sqli_urls), sqli_urls

    xss_urls = [f.url for f in result.findings if f.module == "xss"]
    assert any(url.endswith("/api/search") for url in xss_urls), xss_urls
