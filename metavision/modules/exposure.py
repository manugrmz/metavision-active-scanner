"""Ficheros y paneles sensibles expuestos."""

from __future__ import annotations

import re

from ..models import Confidence, Finding, Severity
from ..utils import curl_command, random_token, text_similarity
from .base import Module


#: (ruta, titulo, severidad, regex de firma, descripcion)
EXPOSURES: list[tuple[str, str, Severity, str, str]] = [
    (".env", "Fichero .env expuesto", Severity.CRITICAL,
     r"(?m)^\s*(APP_KEY|DB_PASSWORD|DB_USERNAME|SECRET_KEY|DATABASE_URL|AWS_ACCESS_KEY_ID)\s*=",
     "Credenciales y secretos de la aplicacion accesibles sin autenticacion."),
    (".git/HEAD", "Repositorio Git expuesto", Severity.CRITICAL,
     r"^ref:\s+refs/", "El directorio .git es accesible: permite reconstruir el codigo fuente."),
    (".git/config", "Configuracion Git expuesta", Severity.HIGH,
     r"\[core\]", "El .git/config revela remotos y configuracion del repositorio."),
    (".svn/entries", "Metadatos Subversion expuestos", Severity.HIGH,
     r"^\d+\s*$|dir\s*$", "Restos de SVN accesibles con historial de codigo."),
    (".hg/requires", "Metadatos Mercurial expuestos", Severity.MEDIUM,
     r"revlog|store", "Directorio .hg accesible."),
    (".DS_Store", "Fichero .DS_Store expuesto", Severity.LOW,
     r"Bud1", "Listado de directorios macOS filtrado."),
    ("backup.sql", "Backup SQL expuesto", Severity.CRITICAL,
     r"(?i)CREATE TABLE|INSERT INTO|DROP TABLE",
     "Volcado de base de datos descargable con datos y hashes."),
    ("dump.sql", "Backup SQL expuesto", Severity.CRITICAL,
     r"(?i)CREATE TABLE|INSERT INTO",
     "Volcado de base de datos descargable."),
    ("db.sql", "Backup SQL expuesto", Severity.CRITICAL,
     r"(?i)CREATE TABLE|INSERT INTO", "Volcado de base de datos descargable."),
    ("backup.zip", "Backup comprimido expuesto", Severity.HIGH,
     r"PK\x03\x04", "Archivo ZIP de backup accesible."),
    ("phpinfo.php", "phpinfo() expuesto", Severity.HIGH,
     r"(?i)PHP Version|phpinfo\(\)", "Revela version, extensiones, rutas y variables de entorno."),
    ("info.php", "phpinfo() expuesto", Severity.HIGH,
     r"(?i)PHP Version|phpinfo\(\)", "Revela configuracion interna de PHP."),
    ("server-status", "Estado del servidor Apache expuesto", Severity.MEDIUM,
     r"(?i)Apache Server Status|Server Version", "Metricas y peticiones en curso del servidor."),
    ("server-info", "Configuracion Apache expuesta", Severity.MEDIUM,
     r"(?i)Apache Server Information", "Modulos y configuracion de Apache."),
    ("actuator/env", "Spring Actuator /env expuesto", Severity.HIGH,
     r'"propertySources"|"activeProfiles"', "Variables de entorno y secretos del backend."),
    ("actuator/health", "Spring Actuator /health expuesto", Severity.LOW,
     r'"status"\s*:\s*"UP"', "Estado interno del servicio filtrado."),
    ("swagger-ui.html", "Swagger UI expuesto", Severity.MEDIUM,
     r"(?i)swagger-ui", "Documentacion interactiva de la API publica."),
    ("v2/api-docs", "Especificacion Swagger expuesta", Severity.MEDIUM,
     r'"swagger"\s*:\s*"2', "Contrato completo de la API sin autenticacion."),
    ("openapi.json", "Especificacion OpenAPI expuesta", Severity.MEDIUM,
     r'"openapi"\s*:\s*"3', "Contrato completo de la API sin autenticacion."),
    ("api-docs", "Documentacion de API expuesta", Severity.MEDIUM,
     r"(?i)swagger|openapi", "Documentacion de la API accesible."),
    ("graphql", "Endpoint GraphQL expuesto", Severity.LOW,
     r"(?i)graphql|__schema|must provide query", "Interfaz GraphQL detectable (posible introspeccion)."),
    ("web.config", "web.config expuesto", Severity.HIGH,
     r"<configuration", "Configuracion ASP.NET con cadenas de conexion."),
    (".htaccess", "Fichero .htaccess expuesto", Severity.MEDIUM,
     r"(?i)RewriteEngine|AuthUserFile|AuthType", "Reglas internas de Apache y rutas de auth."),
    (".aws/credentials", "Credenciales AWS expuestas", Severity.CRITICAL,
     r"aws_access_key_id", "Claves de acceso a AWS en el servidor web."),
    ("crossdomain.xml", "crossdomain.xml permisivo", Severity.LOW,
     r"<cross-domain-policy", "Politica Flash/Silverlight antigua; revisar allow-access-from."),
    ("console", "Consola H2 expuesta", Severity.HIGH,
     r"(?i)H2 Console|h2console", "Consola de administracion de base de datos H2."),
    ("robots.txt", "robots.txt accesible", Severity.INFO,
     r"(?i)user-agent:", "Puede revelar rutas internas que el propietario quiere ocultar."),
    ("sitemap.xml", "sitemap.xml accesible", Severity.INFO,
     r"<urlset", "Mapa del sitio util para ampliar el reconocimiento."),
    (".well-known/security.txt", "security.txt accesible", Severity.INFO,
     r"(?i)Contact:", "Canal de reporte de vulnerabilidades publicado."),
]


class ExposureModule(Module):
    name = "exposure"
    title = "Ficheros y paneles expuestos"

    async def run(self) -> list[Finding]:
        base = self.ctx.target.rstrip("/") + "/"
        notfound = await self.client.get(
            base + f"metavision-not-found-{random_token(4)}.txt"
        )
        soft404 = notfound.text if notfound.status == 200 else ""
        findings: list[Finding] = []

        for path, title, severity, signature, description in EXPOSURES:
            url = base + path
            resp = await self.client.get(url)
            if resp.status not in (200, 206):
                continue
            if resp.status == 200 and soft404 and text_similarity(resp.text, soft404) > 0.985:
                continue
            if not _matches(resp, signature):
                continue
            findings.append(
                self.finding(
                    title=title,
                    severity=severity,
                    url=resp.url,
                    description=description + _robots_note(path, resp.text),
                    remediation=(
                        "Bloquear el acceso a nivel de servidor/proxy y eliminar "
                        "los ficheros de backup y metadatos del document root."
                    ),
                    poc=curl_command("GET", resp.url),
                    confidence=Confidence.CERTAIN,
                    evidence=[resp.exchange],
                    cwe="CWE-538",
                    owasp="A01:2021 Broken Access Control",
                    tags=["exposicion", "recon"],
                )
            )
        return findings


def _matches(resp, signature: str) -> bool:
    if signature.startswith("PK"):
        return resp.content[:4] == b"PK\x03\x04"
    return re.search(signature, resp.text[:200_000]) is not None


def _robots_note(path: str, body: str) -> str:
    if not path.endswith("robots.txt"):
        return ""
    disallowed = re.findall(r"(?im)^\s*Disallow:\s*(\S+)", body)
    if not disallowed:
        return ""
    return " Rutas ocultas declaradas: " + ", ".join(disallowed[:20]) + "."
