"""Navegador real (Playwright) para SPA, verificacion de XSS y evidencias.

El navegador es opcional: si Playwright o Chromium no estan disponibles, el
motor sigue funcionando con el cliente HTTP.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .utils import random_token

try:  # pragma: no cover - dependencia opcional
    from playwright.async_api import async_playwright

    PLAYWRIGHT_AVAILABLE = True
except Exception:  # noqa: BLE001
    async_playwright = None
    PLAYWRIGHT_AVAILABLE = False


class BrowserUnavailable(RuntimeError):
    """Playwright/Chromium no esta instalado."""


@dataclass
class RenderedPage:
    url: str
    status: int
    html: str
    title: str


class BrowserEngine:
    """Envoltorio minimo de Chromium headless."""

    def __init__(
        self,
        *,
        headless: bool = True,
        timeout: float = 20.0,
        verify_tls: bool = True,
        user_agent: str = "METAVISION/1.0 (browser)",
        screenshot_dir: str | None = None,
    ) -> None:
        self.headless = headless
        self.timeout_ms = int(timeout * 1000)
        self.verify_tls = verify_tls
        self.user_agent = user_agent
        self.screenshot_dir = Path(screenshot_dir) if screenshot_dir else None
        self._playwright = None
        self._browser = None
        self._context = None

    @staticmethod
    def available() -> bool:
        return PLAYWRIGHT_AVAILABLE

    # ------------------------------------------------------------- lifecycle
    async def start(self) -> "BrowserEngine":
        if not PLAYWRIGHT_AVAILABLE:
            raise BrowserUnavailable(
                "Instala playwright y su Chromium: pip install playwright && playwright install chromium"
            )
        self._playwright = await async_playwright().start()
        self._browser = await self._playwright.chromium.launch(
            headless=self.headless, args=["--no-sandbox", "--disable-dev-shm-usage"]
        )
        self._context = await self._browser.new_context(
            ignore_https_errors=not self.verify_tls,
            user_agent=self.user_agent,
        )
        await self._context.route("**/*", self._route)
        return self

    async def stop(self) -> None:
        for closer in (
            getattr(self._context, "close", None),
            getattr(self._browser, "close", None),
            getattr(self._playwright, "stop", None),
        ):
            if closer is None:
                continue
            try:
                await closer()
            except Exception:  # noqa: BLE001
                pass
        self._context = None
        self._browser = None
        self._playwright = None

    async def __aenter__(self) -> "BrowserEngine":
        return await self.start()

    async def __aexit__(self, *exc_info: Any) -> None:
        await self.stop()

    @staticmethod
    async def _route(route) -> None:  # pragma: no cover - red
        if route.request.resource_type in ("image", "media", "font"):
            await route.abort()
        else:
            await route.continue_()

    # ---------------------------------------------------------------- render
    async def render(self, url: str, *, wait_ms: int = 600) -> RenderedPage | None:
        if self._context is None:
            return None
        page = await self._context.new_page()
        try:
            response = await page.goto(
                url, wait_until="domcontentloaded", timeout=self.timeout_ms
            )
            await page.wait_for_timeout(wait_ms)
            html = await page.content()
            title = await page.title()
            return RenderedPage(
                url=page.url,
                status=response.status if response else 200,
                html=html,
                title=title,
            )
        except Exception:  # noqa: BLE001 - una pagina rota no detiene el scan
            try:
                html = await page.content()
            except Exception:  # noqa: BLE001
                html = ""
            return RenderedPage(url=page.url, status=0, html=html, title="") if html else None
        finally:
            await page.close()

    # ------------------------------------------------------------ XSS real
    async def confirm_xss(
        self,
        url: str,
        marker: str,
        *,
        wait_ms: int = 900,
        screenshot_path: str | None = None,
    ) -> bool:
        """Navega a ``url`` y confirma que salta un dialogo con el marcador."""
        if self._context is None:
            return False
        page = await self._context.new_page()
        triggered = False
        messages: list[str] = []

        async def handle_dialog(dialog) -> None:
            nonlocal triggered
            try:
                messages.append(dialog.message or "")
                if marker and marker in (dialog.message or ""):
                    triggered = True
                elif not marker:
                    triggered = True
                await dialog.dismiss()
            except Exception:  # noqa: BLE001
                pass

        page.on("dialog", lambda dialog: _spawn(handle_dialog(dialog)))
        try:
            await page.goto(url, wait_until="domcontentloaded", timeout=self.timeout_ms)
            await page.wait_for_timeout(wait_ms)
            if not triggered:
                # Payloads javascript: se disparan al pulsar el enlace.
                try:
                    link = page.locator(f'a[href*="{marker}"]').first
                    if await link.count():
                        await link.click(timeout=1200)
                        await page.wait_for_timeout(400)
                except Exception:  # noqa: BLE001
                    pass
            if screenshot_path:
                await self._safe_screenshot(page, screenshot_path)
            return triggered
        except Exception:  # noqa: BLE001
            return triggered
        finally:
            await page.close()

    async def screenshot(self, url: str, path: str) -> bool:
        if self._context is None:
            return False
        page = await self._context.new_page()
        try:
            await page.goto(url, wait_until="domcontentloaded", timeout=self.timeout_ms)
            await page.wait_for_timeout(500)
            await self._safe_screenshot(page, path)
            return True
        except Exception:  # noqa: BLE001
            return False
        finally:
            await page.close()

    async def pdf(self, url: str, path: str) -> bool:
        """Imprime una URL (incluido file://) a PDF."""
        if self._context is None:
            return False
        page = await self._context.new_page()
        try:
            await page.goto(url, wait_until="load", timeout=self.timeout_ms)
            await page.wait_for_timeout(400)
            await page.pdf(path=path, format="A4", print_background=True)
            return True
        except Exception:  # noqa: BLE001
            return False
        finally:
            await page.close()

    async def _safe_screenshot(self, page, path: str) -> None:
        try:
            target = Path(path)
            target.parent.mkdir(parents=True, exist_ok=True)
            await page.screenshot(path=str(target), full_page=False)
        except Exception:  # noqa: BLE001
            pass

    def screenshot_for(self, scan_id: str, fingerprint: str) -> str | None:
        if self.screenshot_dir is None:
            return None
        return str(self.screenshot_dir / f"{scan_id}-{fingerprint[:10]}-{random_token(2)}.png")


def _spawn(coro) -> None:  # pragma: no cover - utilidad
    import asyncio

    asyncio.ensure_future(coro)
