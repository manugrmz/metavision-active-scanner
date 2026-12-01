"""Control de alcance: ninguna peticion sale del objetivo autorizado."""

from __future__ import annotations

import fnmatch
import ipaddress
import re
import socket
import threading
from dataclasses import dataclass, field
from urllib.parse import urlsplit


class OutOfScopeError(RuntimeError):
    """La URL solicitada queda fuera del alcance autorizado."""


@dataclass
class Scope:
    """Delimita hosts, esquemas y direcciones IP permitidas.

    Por defecto solo se permite el host del objetivo y su variante ``www``.
    Las IPs privadas/loopback/link-local quedan bloqueadas salvo que se active
    ``allow_private`` (necesario para laboratorios locales).
    """

    target: str
    allowed_hosts: list[str] = field(default_factory=list)
    allow_private: bool = False
    exclude_patterns: list[str] = field(default_factory=list)
    _dns_cache: dict[str, list[str]] = field(default_factory=dict, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def __post_init__(self) -> None:
        host = (urlsplit(self.target).hostname or "").lower()
        if not host:
            raise ValueError(f"Objetivo invalido: {self.target!r}")
        if not self.allowed_hosts:
            self.allowed_hosts = [host]
            if not host.startswith("www."):
                self.allowed_hosts.append(f"www.{host}")
            elif host.startswith("www."):
                self.allowed_hosts.append(host[4:])
        self.allowed_hosts = [h.lower().strip() for h in self.allowed_hosts if h.strip()]

    # ------------------------------------------------------------------ hosts
    def host_allowed(self, host: str) -> bool:
        host = (host or "").lower().split(":")[0].strip(".")
        for pattern in self.allowed_hosts:
            if pattern.startswith("*."):
                if host.endswith(pattern[1:]) or host == pattern[2:]:
                    return True
            elif fnmatch.fnmatchcase(host, pattern):
                return True
        return False

    def add_host(self, host: str) -> None:
        host = host.lower().strip()
        if host and host not in self.allowed_hosts:
            self.allowed_hosts.append(host)

    # ------------------------------------------------------------------- urls
    def check(self, url: str) -> None:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            raise OutOfScopeError(f"Esquema no permitido: {parts.scheme!r}")
        host = (parts.hostname or "").lower()
        if not host:
            raise OutOfScopeError(f"URL sin host: {url}")
        if not self.host_allowed(host):
            raise OutOfScopeError(f"Host fuera de alcance: {host}")

        for pattern in self.exclude_patterns:
            if re.search(pattern, url):
                raise OutOfScopeError(f"URL excluida por patron {pattern!r}: {url}")

        if host in ("localhost", "localhost.localdomain"):
            if not self.allow_private:
                raise OutOfScopeError("Host local bloqueado (usa --allow-private)")
            return

        if not self.allow_private:
            for ip in self.resolve(host):
                if _is_private(ip):
                    raise OutOfScopeError(
                        f"{host} resuelve a una IP no publica ({ip}); "
                        "usa --allow-private para laboratorios"
                    )

    def allows(self, url: str) -> bool:
        try:
            self.check(url)
            return True
        except OutOfScopeError:
            return False

    # -------------------------------------------------------------------- dns
    def resolve(self, host: str) -> list[str]:
        """Devuelve las IPs del host (cacheado). Lista vacia si no resuelve."""
        try:
            return [str(ipaddress.ip_address(host))]
        except ValueError:
            pass
        with self._lock:
            if host in self._dns_cache:
                return self._dns_cache[host]
        ips: list[str] = []
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            ips = sorted({info[4][0] for info in infos})
        except (socket.gaierror, UnicodeError, OSError):
            ips = []
        with self._lock:
            self._dns_cache[host] = ips
        return ips

    def to_dict(self) -> dict[str, object]:
        return {
            "target": self.target,
            "allowed_hosts": list(self.allowed_hosts),
            "allow_private": self.allow_private,
            "exclude_patterns": list(self.exclude_patterns),
        }


def _is_private(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    )
