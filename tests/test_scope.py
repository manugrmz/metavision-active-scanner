"""Pruebas del control de alcance."""

from __future__ import annotations

import pytest

from metavision.scope import OutOfScopeError, Scope


def test_mismo_host_y_www():
    scope = Scope("https://example.com")
    assert scope.allows("https://example.com/")
    assert scope.allows("https://www.example.com/login")
    assert not scope.allows("https://evil.com/")
    assert not scope.allows("https://sub.example.com/")
    assert not scope.allows("ftp://example.com/")


def test_wildcard():
    scope = Scope("https://example.com", allowed_hosts=["*.example.com"])
    assert scope.allows("https://api.example.com/")
    assert scope.allows("https://example.com/")
    assert not scope.allows("https://example.org/")


def test_private_bloqueado_por_defecto():
    scope = Scope("http://127.0.0.1:8000")
    with pytest.raises(OutOfScopeError):
        scope.check("http://127.0.0.1:8000/")


def test_private_permitido_en_lab():
    scope = Scope("http://127.0.0.1:8000", allow_private=True)
    scope.check("http://127.0.0.1:8000/admin")


def test_patrones_excluidos():
    scope = Scope("https://example.com", exclude_patterns=[r"/logout"])
    assert scope.allows("https://example.com/")
    with pytest.raises(OutOfScopeError):
        scope.check("https://example.com/logout")
