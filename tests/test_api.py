"""Pruebas de la API REST y del dashboard."""

from __future__ import annotations

import asyncio

import httpx

from metavision.api.server import create_app


def test_api_flujo_completo(lab_url, tmp_path):
    app = create_app(db_path=str(tmp_path / "api-test.db"))

    async def scenario() -> None:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            health = await client.get("/api/health")
            assert health.status_code == 200
            assert health.json()["status"] == "ok"

            modules = await client.get("/api/modules")
            assert modules.status_code == 200
            assert any(m["name"] == "xss" for m in modules.json())

            dashboard = await client.get("/")
            assert dashboard.status_code == 200
            assert "METAVISION" in dashboard.text

            denied = await client.post(
                "/api/scans", json={"target": lab_url, "authorized": False}
            )
            assert denied.status_code == 403

            created = await client.post(
                "/api/scans",
                json={
                    "target": lab_url,
                    "authorized": True,
                    "allow_private": True,
                    "profile": "safe",
                    "modules": ["headers", "cookies", "exposure"],
                },
            )
            assert created.status_code == 202
            scan_id = created.json()["id"]

            record = {}
            for _ in range(160):
                response = await client.get(f"/api/scans/{scan_id}")
                assert response.status_code == 200
                record = response.json()
                if record["status"] in ("finished", "failed", "cancelled"):
                    break
                await asyncio.sleep(0.25)
            assert record["status"] == "finished", record.get("error")
            assert record["summary"]["total"] > 0

            findings = (await client.get(f"/api/scans/{scan_id}/findings")).json()
            assert findings
            assert all("severity" in f for f in findings)

            report_html = await client.get(f"/api/scans/{scan_id}/report.html")
            assert report_html.status_code == 200
            assert "Informe de escaneo" in report_html.text

            report_md = await client.get(f"/api/scans/{scan_id}/report.md")
            assert report_md.status_code == 200
            assert "Hallazgos" in report_md.text

            listing = (await client.get("/api/scans")).json()
            assert any(item["id"] == scan_id for item in listing)

            deleted = await client.delete(f"/api/scans/{scan_id}")
            assert deleted.status_code == 200
            missing = await client.get(f"/api/scans/{scan_id}")
            assert missing.status_code == 404

    asyncio.run(scenario())


def test_api_valida_objetivo(tmp_path):
    app = create_app(db_path=str(tmp_path / "api-test2.db"))

    async def scenario() -> None:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            response = await client.post(
                "/api/scans",
                json={"target": "no-es-una-url", "authorized": True},
            )
            assert response.status_code == 400

    asyncio.run(scenario())


def _scan_payload(lab_url: str) -> dict:
    return {
        "target": lab_url,
        "authorized": True,
        "allow_private": True,
        "profile": "safe",
        "modules": ["headers"],
    }


async def _wait_finished(client: httpx.AsyncClient, scan_id: str) -> dict:
    record: dict = {}
    for _ in range(200):
        record = (await client.get(f"/api/scans/{scan_id}")).json()
        if record["status"] in ("finished", "failed", "cancelled"):
            return record
        await asyncio.sleep(0.2)
    return record


def test_triaje_y_diff(lab_url, tmp_path):
    app = create_app(db_path=str(tmp_path / "api-triage.db"))

    async def scenario() -> None:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            ids = []
            for _ in range(2):
                created = await client.post("/api/scans", json=_scan_payload(lab_url))
                assert created.status_code == 202
                scan_id = created.json()["id"]
                record = await _wait_finished(client, scan_id)
                assert record["status"] == "finished", record.get("error")
                ids.append(scan_id)

            findings = (await client.get(f"/api/scans/{ids[0]}/findings")).json()
            assert findings
            fingerprint = findings[0]["id"]
            assert findings[0]["state"]["status"] == "open"

            patched = await client.patch(
                f"/api/scans/{ids[0]}/findings/{fingerprint}",
                json={"status": "false_positive", "note": "revisado a mano"},
            )
            assert patched.status_code == 200

            refreshed = (await client.get(f"/api/scans/{ids[0]}/findings")).json()
            assert any(
                f["id"] == fingerprint and f["state"]["status"] == "false_positive"
                for f in refreshed
            )

            invalid = await client.patch(
                f"/api/scans/{ids[0]}/findings/{fingerprint}",
                json={"status": "inventado"},
            )
            assert invalid.status_code == 400

            diff = (
                await client.get(
                    f"/api/scans/{ids[1]}/diff", params={"against": ids[0]}
                )
            ).json()
            assert diff["counts"]["persistent"] >= 1
            assert diff["counts"]["new"] == 0
            assert diff["counts"]["fixed"] == 0

    asyncio.run(scenario())
