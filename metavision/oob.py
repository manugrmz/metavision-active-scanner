"""Listener HTTP out-of-band (OOB) para confirmar SSRF, CMDi y ciegos."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .utils import random_token


@dataclass
class OOBHit:
    token: str
    method: str
    path: str
    headers: dict[str, str]
    body: str
    remote: str
    at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, object]:
        return {
            "token": self.token,
            "method": self.method,
            "path": self.path,
            "headers": self.headers,
            "body": self.body,
            "remote": self.remote,
            "at": self.at,
        }


class OOBListener:
    """Servidor HTTP minimo que registra callbacks por token.

    Se usa para demostrar SSRF/inyeccion de comandos ciegos: el payload apunta
    a ``base_url/<token>`` y si llega la peticion, la vulnerabilidad existe.
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        public_host: str | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.public_host = public_host
        self._server: asyncio.AbstractServer | None = None
        self._hits: dict[str, list[OOBHit]] = {}
        self._waiters: dict[str, list[asyncio.Future[OOBHit]]] = {}
        self._tasks: set[asyncio.Task[None]] = set()

    # ------------------------------------------------------------- lifecycle
    async def start(self) -> "OOBListener":
        self._server = await asyncio.start_server(
            self._handle, host=self.host, port=self.port, reuse_address=True
        )
        sockets = self._server.sockets or []
        if sockets:
            self.port = sockets[0].getsockname()[1]
        return self

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        for task in list(self._tasks):
            task.cancel()
        self._tasks.clear()

    @property
    def running(self) -> bool:
        return self._server is not None

    # ------------------------------------------------------------------ urls
    @property
    def base_url(self) -> str:
        host = self.public_host or self.host
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        return f"http://{host}:{self.port}"

    def token(self) -> str:
        return random_token(6)

    def make_url(self, token: str, path: str = "/") -> str:
        if not path.startswith("/"):
            path = "/" + path
        return f"{self.base_url}/{token}{path}"

    # ----------------------------------------------------------------- waits
    async def wait_for(self, token: str, timeout: float = 6.0) -> list[OOBHit]:
        if self._hits.get(token):
            return list(self._hits[token])
        loop = asyncio.get_running_loop()
        future: asyncio.Future[OOBHit] = loop.create_future()
        self._waiters.setdefault(token, []).append(future)
        try:
            await asyncio.wait_for(future, timeout=timeout)
        except asyncio.TimeoutError:
            pass
        finally:
            waiters = self._waiters.get(token, [])
            if future in waiters:
                waiters.remove(future)
        return list(self._hits.get(token, []))

    def hits(self, token: str) -> list[OOBHit]:
        return list(self._hits.get(token, []))

    # --------------------------------------------------------------- server
    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)
        try:
            raw = await asyncio.wait_for(reader.read(65536), timeout=5.0)
            if not raw:
                return
            hit = self._parse(raw, writer)
            if hit is not None:
                self._hits.setdefault(hit.token, []).append(hit)
                for future in self._waiters.get(hit.token, []):
                    if not future.done():
                        future.set_result(hit)
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                b"Content-Length: 2\r\nConnection: close\r\n\r\nok"
            )
            await writer.drain()
        except (asyncio.TimeoutError, ConnectionResetError, OSError):
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except (ConnectionResetError, OSError):
                pass
            if task is not None:
                self._tasks.discard(task)

    def _parse(
        self, raw: bytes, writer: asyncio.StreamWriter
    ) -> OOBHit | None:
        try:
            text = raw.decode("iso-8859-1", errors="replace")
        except Exception:  # pragma: no cover - defensivo
            return None
        head, _, body = text.partition("\r\n\r\n")
        lines = head.split("\r\n")
        if not lines:
            return None
        request_line = lines[0].split(" ")
        if len(request_line) < 2:
            return None
        method, target = request_line[0], request_line[1]
        if target.startswith("http://") or target.startswith("https://"):
            path = urlsplit(target).path
        else:
            path = target
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                key, value = line.split(":", 1)
                headers[key.strip()] = value.strip()
        token = path.strip("/").split("/")[0]
        if not token:
            return None
        try:
            remote = writer.get_extra_info("peername")
            remote_str = f"{remote[0]}:{remote[1]}" if remote else ""
        except Exception:  # pragma: no cover
            remote_str = ""
        return OOBHit(
            token=token,
            method=method,
            path=path,
            headers=headers,
            body=body[:2000],
            remote=remote_str,
        )
