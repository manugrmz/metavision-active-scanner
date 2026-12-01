"""Pruebas del importador OpenAPI/Swagger."""

from __future__ import annotations

from metavision.openapi import base_url_for, build_attack_points, spec_hosts

SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "Demo", "version": "1"},
    "servers": [{"url": "https://api.example.com/v1"}],
    "paths": {
        "/users/{id}": {
            "get": {
                "parameters": [
                    {"name": "id", "in": "path", "schema": {"type": "integer"}},
                    {
                        "name": "q",
                        "in": "query",
                        "schema": {"type": "string", "example": "hola"},
                    },
                ],
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/search": {
            "post": {
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "query": {"type": "string", "example": "x"},
                                    "page": {"type": "integer"},
                                },
                            }
                        }
                    }
                },
                "responses": {"200": {"description": "ok"}},
            }
        },
    },
}


def test_base_url_y_hosts():
    assert base_url_for(SPEC, "https://target.test") == "https://api.example.com/v1"
    assert spec_hosts(SPEC, "https://target.test") == {"api.example.com"}


def test_puntos_de_ruta_y_query():
    points = build_attack_points(SPEC, "https://target.test")
    path_points = [p for p in points if p.location == "path"]
    assert len(path_points) == 1
    assert path_points[0].url == "https://api.example.com/v1/users/{id}"
    assert path_points[0].param == "id"
    assert path_points[0].baseline_value == "1"

    query_points = [p for p in points if p.location == "query"]
    assert len(query_points) == 1
    assert query_points[0].url == "https://api.example.com/v1/users/1?q=hola"
    assert query_points[0].baseline_value == "hola"


def test_puntos_de_body_json():
    points = build_attack_points(SPEC, "https://target.test")
    json_points = {p.param: p for p in points if p.location == "json"}
    assert set(json_points) == {"query", "page"}
    assert json_points["query"].json_template == {"query": "x", "page": 1}
    assert json_points["query"].method == "POST"


def test_refs_locales():
    spec = {
        "openapi": "3.0.0",
        "paths": {
            "/x": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/Body"}
                            }
                        }
                    }
                }
            }
        },
        "components": {
            "schemas": {
                "Body": {
                    "type": "object",
                    "properties": {"name": {"type": "string"}},
                }
            }
        },
    }
    points = build_attack_points(spec, "https://t.test")
    assert [p.param for p in points if p.location == "json"] == ["name"]
