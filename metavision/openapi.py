"""Importacion de especificaciones OpenAPI/Swagger como superficie de ataque."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urljoin, urlsplit

from .models import AttackPoint

HTTP_METHODS = ("get", "post", "put", "patch", "delete")


class OpenAPIError(RuntimeError):
    """Especificacion ausente o invalida."""


async def load_spec(source: str, client: Any = None) -> dict[str, Any]:
    """Lee un spec desde URL o fichero (JSON o YAML)."""
    if source.startswith(("http://", "https://")):
        if client is None:
            raise OpenAPIError("Se necesita un cliente HTTP para leer el spec remoto")
        response = await client.get(source)
        if response.status != 200:
            raise OpenAPIError(f"No se pudo descargar el spec: HTTP {response.status}")
        text = response.text
    else:
        path = Path(source)
        if not path.is_file():
            raise OpenAPIError(f"Spec no encontrado: {source}")
        text = path.read_text(encoding="utf-8", errors="replace")

    try:
        spec = json.loads(text)
    except json.JSONDecodeError:
        try:
            import yaml  # type: ignore
        except ImportError as exc:
            raise OpenAPIError(
                "El spec parece YAML: instala PyYAML (pip install pyyaml)"
            ) from exc
        try:
            spec = yaml.safe_load(text)
        except Exception as exc:  # noqa: BLE001
            raise OpenAPIError(f"Spec invalido: {exc}") from exc
    if not isinstance(spec, dict):
        raise OpenAPIError("El spec no es un objeto JSON/YAML")
    return spec


def _resolve(spec: dict[str, Any], node: Any, depth: int = 0) -> Any:
    """Resuelve ``$ref`` locales con un limite de recursion."""
    if depth > 6:
        return node
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/"):
            target: Any = spec
            for part in ref[2:].split("/"):
                if not isinstance(target, dict) or part not in target:
                    return {}
                target = target[part]
            return _resolve(spec, target, depth + 1)
        return {key: _resolve(spec, value, depth + 1) for key, value in node.items()}
    if isinstance(node, list):
        return [_resolve(spec, value, depth + 1) for value in node]
    return node


def _sample(schema: dict[str, Any] | None, name: str = "") -> Any:
    if not isinstance(schema, dict):
        return "1"
    if "example" in schema:
        return schema["example"]
    if "default" in schema:
        return schema["default"]
    enum = schema.get("enum")
    if isinstance(enum, list) and enum:
        return enum[0]
    examples = schema.get("examples")
    if isinstance(examples, list) and examples:
        return examples[0]
    kind = schema.get("type")
    if kind == "integer":
        return 1
    if kind == "number":
        return 1.0
    if kind == "boolean":
        return True
    if kind == "array":
        items = schema.get("items") or {}
        return [_sample(items, name)]
    if kind == "object":
        return {
            key: _sample(value, key)
            for key, value in (schema.get("properties") or {}).items()
        }
    fmt = schema.get("format")
    if fmt == "email":
        return "user@example.com"
    if fmt == "date":
        return "2024-01-01"
    if fmt == "date-time":
        return "2024-01-01T00:00:00Z"
    if fmt == "uuid":
        return "00000000-0000-0000-0000-000000000000"
    if fmt == "uri":
        return "https://example.com"
    if name.lower() == "id" or name.lower().endswith("_id"):
        return 1
    return f"{name}-1" if name else "1"


def base_url_for(spec: dict[str, Any], target: str) -> str:
    servers = spec.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        url = str(servers[0].get("url") or "")
        for var, info in (servers[0].get("variables") or {}).items():
            if isinstance(info, dict):
                url = url.replace("{" + var + "}", str(info.get("default", "")))
        if url.startswith(("http://", "https://")):
            return url.rstrip("/")
        return urljoin(target, url).rstrip("/")
    if spec.get("swagger"):
        host = spec.get("host")
        base = str(spec.get("basePath") or "")
        scheme = (spec.get("schemes") or ["https"])[0]
        if host:
            return f"{scheme}://{host}{base}".rstrip("/")
    return target.rstrip("/")


def build_attack_points(spec: dict[str, Any], target: str) -> list[AttackPoint]:
    """Genera puntos de inyeccion (query, path y body JSON) desde el spec."""
    spec = _resolve(spec, spec)
    base = base_url_for(spec, target)
    paths = spec.get("paths") or {}
    points: list[AttackPoint] = []

    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        for method in HTTP_METHODS:
            operation = path_item.get(method)
            if not isinstance(operation, dict):
                continue
            params = [
                _resolve(spec, parameter)
                for parameter in list(path_item.get("parameters") or [])
                + list(operation.get("parameters") or [])
            ]
            params = [p for p in params if isinstance(p, dict) and p.get("name")]

            path_params = [p for p in params if p.get("in") == "path"]
            path_values: dict[str, Any] = {
                p["name"]: _sample(_resolve(spec, p.get("schema") or {}), p["name"])
                for p in path_params
            }
            concrete = path
            for name, value in path_values.items():
                concrete = concrete.replace("{" + name + "}", str(value))
            url = base + concrete

            query_params = [p for p in params if p.get("in") == "query"]
            query_pairs = [
                (
                    p["name"],
                    str(_sample(_resolve(spec, p.get("schema") or {}), p["name"])),
                )
                for p in query_params
            ]
            query_url = url + ("?" + urlencode(query_pairs) if query_pairs else "")

            for parameter in path_params:
                name = parameter["name"]
                template = base + path
                for other, value in path_values.items():
                    if other != name:
                        template = template.replace("{" + other + "}", str(value))
                points.append(
                    AttackPoint(
                        url=template,
                        method=method.upper(),
                        param=name,
                        location="path",
                        baseline_value=str(path_values[name]),
                    )
                )

            baseline_map = dict(query_pairs)
            for parameter in query_params:
                name = parameter["name"]
                points.append(
                    AttackPoint(
                        url=query_url,
                        method=method.upper(),
                        param=name,
                        location="query",
                        baseline_value=baseline_map.get(name, ""),
                    )
                )

            body_schema: dict[str, Any] | None = None
            if isinstance(operation.get("requestBody"), dict):
                request_body = _resolve(spec, operation["requestBody"])
                for content_type, media in (request_body.get("content") or {}).items():
                    if "json" in str(content_type):
                        body_schema = _resolve(spec, (media or {}).get("schema") or {})
                        break
            if body_schema is None:
                for parameter in params:
                    if parameter.get("in") == "body":
                        body_schema = _resolve(spec, parameter.get("schema") or {})
                        break
            if isinstance(body_schema, dict) and body_schema.get("properties"):
                template = {
                    key: _sample(_resolve(spec, value), key)
                    for key, value in body_schema["properties"].items()
                }
                for prop in template:
                    points.append(
                        AttackPoint(
                            url=url,
                            method=method.upper(),
                            param=prop,
                            location="json",
                            baseline_value=str(template[prop]),
                            json_template=template,
                        )
                    )

    unique: dict[tuple[str, str, str, str], AttackPoint] = {}
    for point in points:
        unique[(point.url, point.method, point.param, point.location)] = point
    return list(unique.values())


def spec_hosts(spec: dict[str, Any], target: str) -> set[str]:
    """Hosts que el spec pretende cubrir (para el guard de alcance)."""
    hosts: set[str] = set()
    servers = spec.get("servers")
    if isinstance(servers, list):
        for server in servers:
            if not isinstance(server, dict):
                continue
            url = str(server.get("url") or "")
            if url.startswith(("http://", "https://")):
                host = urlsplit(url).hostname
                if host:
                    hosts.add(host.lower())
    if spec.get("swagger") and spec.get("host"):
        hosts.add(str(spec["host"]).lower())
    if not hosts:
        host = urlsplit(target).hostname
        if host:
            hosts.add(host.lower())
    return hosts
