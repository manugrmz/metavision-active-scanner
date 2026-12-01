"""Interfaz de linea de comandos de METAVISION."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .diff import diff_dicts
from .engine import PROFILES, AuthorizationRequired, ScanError, ScanOptions, Scanner
from .models import SEVERITY_LABEL
from .modules import catalog
from .report import save_reports
from .utils import now_iso

LEGAL = (
    "METAVISION envia payloads activos (XSS, SQLi, SSRF, LFI, SSTI, CMDi).\n"
    "Usalo SOLO contra sistemas con autorizacion escrita y explicita.\n"
    "El uso no autorizado puede ser delito (p. ej. art. 197 bis CP en Espana)."
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="metavision",
        description="METAVISION - escaner de vulnerabilidades web ofensivo con PoC.",
        epilog=LEGAL,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"METAVISION {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Escanear un objetivo autorizado")
    scan.add_argument("target", help="URL base, p. ej. https://ejemplo.com")
    scan.add_argument("--profile", choices=sorted(PROFILES), default="normal")
    scan.add_argument("--modules", help="Lista separada por comas (por defecto: all)")
    scan.add_argument("--authorized", action="store_true", help="Confirmo que tengo autorizacion")
    scan.add_argument("--allow-private", action="store_true", help="Permitir IPs privadas (laboratorio)")
    scan.add_argument("--rps", type=float, help="Peticiones por segundo y host")
    scan.add_argument("--concurrency", type=int, help="Peticiones concurrentes")
    scan.add_argument("--timeout", type=float, help="Timeout por peticion (s)")
    scan.add_argument("--max-pages", type=int, help="Paginas maximas a rastrear")
    scan.add_argument("--max-depth", type=int, help="Profundidad maxima de rastreo")
    scan.add_argument("--no-time-based", action="store_true", help="Desactivar pruebas ciegas por tiempo")
    scan.add_argument("--no-oob", action="store_true", help="Desactivar listener out-of-band")
    scan.add_argument("--oob-host", default="127.0.0.1")
    scan.add_argument("--oob-port", type=int, default=0)
    scan.add_argument("--oob-public-host", help="Host publico para callbacks (ngrok, VPS...)")
    scan.add_argument("--no-verify-tls", action="store_true", help="No validar TLS")
    scan.add_argument("--header", action="append", default=[], metavar="K:V")
    scan.add_argument("--cookie", help="Cabecera Cookie completa")
    scan.add_argument("--proxy", help="Proxy HTTP(S), p. ej. http://127.0.0.1:8080")
    scan.add_argument("--include-host", action="append", default=[], help="Host adicional permitido")
    scan.add_argument("--exclude", action="append", default=[], help="Regex de URLs excluidas")
    scan.add_argument("--browser", action="store_true", help="Usar Chromium real (SPA + XSS verificado)")
    scan.add_argument("--browser-pages", type=int, default=5, help="Paginas a renderizar con navegador")
    scan.add_argument("--screenshots", action="store_true", help="Capturas de XSS confirmados")
    scan.add_argument("--pdf", action="store_true", help="Generar tambien el informe en PDF")
    scan.add_argument("--login-url", help="URL del endpoint de login")
    scan.add_argument("--login-data", help="Datos del login: 'user=admin&pass=secreto'")
    scan.add_argument("--login-json", help='Login JSON: \'{"username":"admin","password":"x"}\'')
    scan.add_argument("--login-check", help="Regex que solo aparece con sesion iniciada")
    scan.add_argument("--basic-auth", help="HTTP Basic: usuario:password")
    scan.add_argument("--wordlist", help="Wordlist de rutas (o 'common' para la incluida)")
    scan.add_argument("--wordlist-limit", type=int, default=200, help="Maximo de rutas a probar")
    scan.add_argument("--openapi", help="Spec OpenAPI/Swagger (URL o fichero)")
    scan.add_argument("-o", "--output", default="reports", help="Directorio de informes")
    scan.add_argument("--no-report", action="store_true", help="No escribir ficheros")

    serve = sub.add_parser("serve", help="API REST + dashboard web")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument("--db", default="metavision.db", help="Ruta de la base SQLite")

    diff = sub.add_parser("diff", help="Comparar dos informes JSON")
    diff.add_argument("previous", help="Informe JSON anterior")
    diff.add_argument("current", help="Informe JSON nuevo")

    sub.add_parser("modules", help="Listar modulos disponibles")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return cmd_scan(args)
    if args.command == "serve":
        return cmd_serve(args)
    if args.command == "diff":
        return cmd_diff(args)
    if args.command == "modules":
        return cmd_modules()
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    authorized = args.authorized or os.environ.get("METAVISION_AUTHORIZED") == "1"
    if not authorized:
        print(LEGAL, file=sys.stderr)
        print(
            "\nRepite con --authorized (o METAVISION_AUTHORIZED=1) para confirmar.", file=sys.stderr
        )
        return 2

    headers: dict[str, str] = {}
    for item in args.header:
        key, _, value = item.partition(":")
        if key.strip():
            headers[key.strip()] = value.strip()

    modules = None
    if args.modules:
        modules = [m.strip() for m in args.modules.split(",") if m.strip()]

    data: dict[str, Any] = {
        "target": args.target,
        "profile": args.profile,
        "modules": modules,
        "authorized": True,
        "allow_private": args.allow_private,
        "time_based": not args.no_time_based,
        "oob": not args.no_oob,
        "oob_host": args.oob_host,
        "oob_port": args.oob_port,
        "oob_public_host": args.oob_public_host,
        "verify_tls": not args.no_verify_tls,
        "headers": headers,
        "cookie": args.cookie,
        "proxy": args.proxy,
        "include_hosts": args.include_host,
        "exclude_patterns": args.exclude,
        "browser": args.browser,
        "browser_pages": args.browser_pages,
        "screenshots": args.screenshots,
        "login_url": args.login_url,
        "login_check": args.login_check,
        "basic_auth": args.basic_auth,
        "wordlist": args.wordlist,
        "wordlist_limit": args.wordlist_limit,
        "openapi": args.openapi,
    }
    if args.login_data:
        data["login_data"] = _parse_pairs(args.login_data)
    if args.login_json:
        try:
            data["login_json"] = json.loads(args.login_json)
        except json.JSONDecodeError as exc:
            print(f"Error en --login-json: {exc}", file=sys.stderr)
            return 2
    for key in ("rps", "concurrency", "timeout", "max_pages", "max_depth"):
        if getattr(args, key) is not None:
            data[key] = getattr(args, key)

    try:
        options = ScanOptions.from_dict(data)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print(f"METAVISION {__version__} - {now_iso()}")
    print(f"Objetivo : {options.target}")
    print(f"Perfil   : {options.profile}  |  Modulos: {', '.join(modules or ['all'])}")
    print(f"Limites  : {options.rps} rps, {options.concurrency} hilos, {options.max_pages} paginas")
    extras = []
    if options.browser:
        extras.append("navegador")
    if options.login_url or options.basic_auth:
        extras.append("autenticado")
    if options.wordlist:
        extras.append(f"wordlist={options.wordlist}")
    if options.openapi:
        extras.append("openapi")
    if extras:
        print(f"Extras   : {', '.join(extras)}")
    print("-" * 68)

    def on_event(event: dict[str, Any]) -> None:
        if event.get("type") != "progress":
            return
        percent = event.get("percent", 0)
        print(f"[{percent:3d}%] {event.get('message', '')}", flush=True)

    scanner = Scanner(options, on_event=on_event)
    try:
        result = asyncio.run(scanner.run())
    except AuthorizationRequired as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except ScanError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nInterrumpido.", file=sys.stderr)
        return 130

    summary = result.summary()
    print("-" * 68)
    print(f"Riesgo: {summary['risk_score']}/100 ({summary['risk_level']})  |  "
          f"{summary['total']} hallazgos  |  {result.stats.requests} peticiones  |  "
          f"{summary['duration_s']}s")
    for key, label in SEVERITY_LABEL.items():
        count = summary["counts"].get(key, 0)
        if count:
            print(f"  {label:12s} {count}")
    print()
    for finding in result.sorted_findings():
        if finding.severity_value in ("critical", "high", "medium"):
            print(f"  [{finding.severity_value.upper():8s}] {finding.title}")
            print(f"             {finding.url}")

    if not args.no_report:
        paths = save_reports(result, args.output)
        print("\nInformes:")
        for kind, path in paths.items():
            print(f"  {kind:9s} {path}")
        if args.pdf:
            pdf_path = str(Path(paths["html"]).with_suffix(".pdf"))
            if asyncio.run(_render_pdf(paths["html"], pdf_path)):
                print(f"  pdf       {pdf_path}")
            else:
                print("  pdf       no disponible (instala Playwright y su Chromium)")
    return 0


async def _render_pdf(html_path: str, pdf_path: str) -> bool:
    from .browser import BrowserEngine

    if not BrowserEngine.available():
        return False
    browser = BrowserEngine(headless=True)
    try:
        await browser.start()
        return await browser.pdf(Path(html_path).resolve().as_uri(), pdf_path)
    except Exception:  # noqa: BLE001
        return False
    finally:
        await browser.stop()


def cmd_diff(args: argparse.Namespace) -> int:
    try:
        previous = json.loads(Path(args.previous).read_text(encoding="utf-8"))
        current = json.loads(Path(args.current).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Error leyendo informes: {exc}", file=sys.stderr)
        return 1
    result = diff_dicts(current, previous)
    counts = result["counts"]
    print(
        f"Nuevos: {counts['new']}  |  Corregidos: {counts['fixed']}  |  "
        f"Persisten: {counts['persistent']}"
    )
    for label, key in (("NUEVO", "new"), ("CORREGIDO", "fixed")):
        for finding in result[key]:
            print(
                f"  [{label:9s}] {finding.get('severity_label', ''):12s} "
                f"{finding.get('title', '')}"
            )
            print(f"              {finding.get('url', '')}")
    return 0


def _parse_pairs(raw: str) -> dict[str, str]:
    pairs: dict[str, str] = {}
    for part in raw.replace("&", ",").split(","):
        part = part.strip()
        if not part:
            continue
        key, _, value = part.partition("=")
        if key.strip():
            pairs[key.strip()] = value
    return pairs


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from .api.server import create_app

    app = create_app(db_path=args.db)
    print(f"METAVISION API en http://{args.host}:{args.port}  (dashboard en /)")
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


def cmd_modules() -> int:
    for mod in catalog():
        print(f"{mod['name']:10s} {mod['title']}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
