"""Registro de modulos disponibles."""

from __future__ import annotations

from .base import Module, ScanContext
from .cmdi import CMDiModule
from .cookies import CookiesModule
from .cors import CorsModule
from .csrf import CSRFModule
from .discovery import DiscoveryModule
from .exposure import ExposureModule
from .headers import HeadersModule
from .lfi import LFIModule
from .redirect import RedirectModule
from .sqli import SQLiModule
from .ssrf import SSRFModule
from .ssti import SSTIModule
from .tech import TechModule
from .tls import TLSModule
from .xss import XSSModule

#: Orden de ejecucion: reconocimiento barato primero, inyeccion despues.
ALL_MODULES: list[type[Module]] = [
    TechModule,
    HeadersModule,
    TLSModule,
    CookiesModule,
    CorsModule,
    ExposureModule,
    DiscoveryModule,
    CSRFModule,
    RedirectModule,
    LFIModule,
    SSTIModule,
    XSSModule,
    SQLiModule,
    SSRFModule,
    CMDiModule,
]

MODULE_MAP: dict[str, type[Module]] = {m.name: m for m in ALL_MODULES}


def catalog() -> list[dict[str, str]]:
    return [
        {
            "name": m.name,
            "title": m.title,
            "description": m.description or (m.__doc__ or "").strip(),
        }
        for m in ALL_MODULES
    ]


def select_modules(names: list[str] | None) -> list[type[Module]]:
    if not names or "all" in names:
        return list(ALL_MODULES)
    selected = []
    for name in names:
        module = MODULE_MAP.get(name)
        if module is not None and module not in selected:
            selected.append(module)
    return selected or list(ALL_MODULES)


__all__ = ["ALL_MODULES", "MODULE_MAP", "catalog", "select_modules", "Module", "ScanContext"]
