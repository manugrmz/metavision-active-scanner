"""Contrato comun de los modulos y utilidades de inyeccion."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable
from urllib.parse import quote

from ..models import AttackPoint, Finding
from ..utils import curl_command, set_query_param

if TYPE_CHECKING:
    from ..crawler import CrawlResult
    from ..engine import ScanOptions
    from ..http import HttpClient, Response
    from ..oob import OOBListener


@dataclass
class ScanContext:
    """Todo lo que un modulo necesita para trabajar."""

    target: str
    client: "HttpClient"
    options: "ScanOptions"
    crawl: "CrawlResult"
    oob: "OOBListener | None" = None
    log: Callable[[str], None] = lambda message: None
    technologies: list[str] = field(default_factory=list)

    @property
    def attack_points(self) -> list[AttackPoint]:
        return self.crawl.attack_points


class Module:
    """Clase base de los modulos de deteccion."""

    name: str = "base"
    title: str = "Modulo base"
    description: str = ""
    requires_crawl: bool = False

    def __init__(self, ctx: ScanContext) -> None:
        self.ctx = ctx
        self.client = ctx.client
        self.options = ctx.options
        self.crawl = ctx.crawl
        self.oob = ctx.oob

    async def run(self) -> list[Finding]:  # pragma: no cover - interfaz
        raise NotImplementedError

    # ----------------------------------------------------------- inyeccion
    async def inject(
        self, point: AttackPoint, payload: str, **kwargs: Any
    ) -> "Response":
        """Envia ``payload`` en el parametro del punto de ataque."""
        if point.location == "form" and point.form is not None:
            form = point.form
            data = {i.name: i.value for i in form.inputs if i.name}
            data[point.param] = payload
            if form.method.upper() == "GET":
                return await self.client.get(point.url, params=data, **kwargs)
            return await self.client.post(point.url, data=data, **kwargs)
        if point.location == "path":
            url = point.url.replace("{" + point.param + "}", quote(payload, safe=""))
            return await self.client.request(point.method, url, **kwargs)
        if point.location == "json":
            body = dict(point.json_template or {})
            body[point.param] = payload
            return await self.client.request(
                point.method, point.url, json_body=body, **kwargs
            )
        url = set_query_param(point.url, point.param, payload)
        return await self.client.get(url, **kwargs)

    @staticmethod
    def curl_for(point: AttackPoint, payload: str) -> str:
        if point.location == "form" and point.form is not None:
            form = point.form
            data = {i.name: i.value for i in form.inputs if i.name}
            data[point.param] = payload
            if form.method.upper() == "GET":
                return curl_command("GET", set_query_param(point.url, point.param, payload))
            body = "&".join(f"{k}={v}" for k, v in data.items())
            return curl_command(
                "POST",
                point.url,
                {"Content-Type": "application/x-www-form-urlencoded"},
                body,
            )
        if point.location == "path":
            url = point.url.replace("{" + point.param + "}", quote(payload, safe=""))
            return curl_command(point.method, url)
        if point.location == "json":
            body = dict(point.json_template or {})
            body[point.param] = payload
            return curl_command(
                point.method,
                point.url,
                {"Content-Type": "application/json"},
                json.dumps(body),
            )
        return curl_command("GET", set_query_param(point.url, point.param, payload))

    # ------------------------------------------------------------ filtrado
    def points_for_params(
        self, params: set[str], *, limit: int = 60
    ) -> list[AttackPoint]:
        found: list[AttackPoint] = []
        for point in self.ctx.attack_points:
            if point.param.lower() in params:
                found.append(point)
            if len(found) >= limit:
                break
        return found

    def points_by_location(self, location: str) -> list[AttackPoint]:
        return [p for p in self.ctx.attack_points if p.location == location]

    def finding(self, **kwargs: Any) -> Finding:
        kwargs.setdefault("module", self.name)
        return Finding(**kwargs)


def first_exchange(*responses: "Response") -> list:
    return [r.exchange for r in responses if r is not None and r.status > 0]
