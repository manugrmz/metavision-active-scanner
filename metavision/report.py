"""Generacion de informes JSON, Markdown y HTML autocontenido."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from urllib.parse import urlsplit

from .models import Finding, ScanResult, SEVERITY_LABEL
from .utils import html_escape


def to_json(result: ScanResult, *, indent: int = 2) -> str:
    return json.dumps(result.to_dict(), ensure_ascii=False, indent=indent)


def to_markdown(result: ScanResult) -> str:
    summary = result.summary()
    host = urlsplit(result.target).netloc or result.target
    lines: list[str] = []
    lines.append(f"# Informe de escaneo - {host}")
    lines.append("")
    lines.append(f"- **Objetivo:** {result.target}")
    lines.append(f"- **Perfil:** {result.profile}")
    lines.append(f"- **Escaneo:** `{result.scan_id}`")
    lines.append(f"- **Inicio:** {_fmt_time(result.started_at)}")
    lines.append(f"- **Duracion:** {summary['duration_s']} s")
    lines.append(f"- **Riesgo global:** {summary['risk_score']}/100 ({summary['risk_level']})")
    lines.append(f"- **Peticiones:** {result.stats.requests}")
    lines.append("")
    lines.append("## Resumen")
    lines.append("")
    lines.append("| Severidad | Hallazgos |")
    lines.append("| --- | ---: |")
    for key, label in SEVERITY_LABEL.items():
        lines.append(f"| {label} | {summary['counts'].get(key, 0)} |")
    lines.append(f"| **Total** | **{summary['total']}** |")
    lines.append("")

    if result.technologies:
        lines.append("## Tecnologias detectadas")
        lines.append("")
        lines.append(", ".join(result.technologies))
        lines.append("")

    lines.append("## Hallazgos")
    lines.append("")
    if not result.findings:
        lines.append("No se detectaron hallazgos con los modulos seleccionados.")
        lines.append("")
    for index, finding in enumerate(result.sorted_findings(), start=1):
        lines.extend(_finding_markdown(index, finding))

    if result.errors:
        lines.append("## Errores y limitaciones")
        lines.append("")
        for error in result.errors:
            lines.append(f"- {error}")
        lines.append("")

    lines.append("---")
    lines.append("")
    lines.append(
        "Generado por METAVISION. Solo para pruebas autorizadas. Los resultados "
        "deben validarse manualmente antes de su explotacion."
    )
    return "\n".join(lines)


def _finding_markdown(index: int, f: Finding) -> list[str]:
    d = f.to_dict()
    lines = [
        f"### {index}. [{d['severity_label'].upper()}] {f.title}",
        "",
        f"- **Modulo:** `{f.module}`",
        f"- **URL:** {f.url}",
    ]
    if f.parameter:
        lines.append(f"- **Parametro:** `{f.parameter}` ({f.method})")
    lines.append(f"- **Confianza:** {d['confidence_label']}")
    lines.append(f"- **CVSS:** {d['cvss']}")
    if f.cwe:
        lines.append(f"- **CWE:** {f.cwe}")
    if f.owasp:
        lines.append(f"- **OWASP:** {f.owasp}")
    lines.append("")
    lines.append(f.description)
    lines.append("")
    if f.impact:
        lines.append(f"**Impacto:** {f.impact}")
        lines.append("")
    if f.remediation:
        lines.append(f"**Remediacion:** {f.remediation}")
        lines.append("")
    if f.payload:
        lines.append("**Payload:**")
        lines.append("")
        lines.append("```")
        lines.append(str(f.payload))
        lines.append("```")
        lines.append("")
    if f.poc:
        lines.append("**PoC reproducible:**")
        lines.append("")
        lines.append("```bash")
        lines.append(f.poc)
        lines.append("```")
        lines.append("")
    if f.screenshots:
        lines.append("**Capturas de evidencia:** " + ", ".join(f.screenshots))
        lines.append("")
    for exchange in f.evidence[:2]:
        lines.append("<details><summary>Evidencia HTTP</summary>")
        lines.append("")
        lines.append("```http")
        lines.append(f"{exchange.method} {exchange.url}")
        for key, value in list(exchange.request_headers.items())[:12]:
            lines.append(f"{key}: {value}")
        if exchange.request_body:
            lines.append("")
            lines.append(exchange.request_body)
        lines.append("")
        lines.append(f"HTTP {exchange.status} ({exchange.elapsed_ms:.0f} ms)")
        for key, value in list(exchange.response_headers.items())[:12]:
            lines.append(f"{key}: {value}")
        if exchange.response_excerpt:
            lines.append("")
            lines.append(exchange.response_excerpt)
        lines.append("```")
        lines.append("")
        lines.append("</details>")
        lines.append("")
    if f.references:
        lines.append("**Referencias:** " + ", ".join(f.references))
        lines.append("")
    return lines


_HTML_TEMPLATE = """<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>METAVISION - {title}</title>
<style>
:root {{ color-scheme: dark; }}
* {{ box-sizing: border-box; }}
body {{ margin:0; font-family: ui-sans-serif, system-ui, "Segoe UI", sans-serif;
  background:#0b0f16; color:#dbe4f0; }}
.wrap {{ max-width: 1100px; margin: 0 auto; padding: 32px 20px 64px; }}
header {{ border-bottom:1px solid #1e293b; padding-bottom:20px; margin-bottom:28px; }}
h1 {{ margin:0 0 6px; font-size:26px; letter-spacing:-.02em; }}
h2 {{ margin:36px 0 14px; font-size:19px; }}
.meta {{ color:#8b9bb4; font-size:13px; line-height:1.7; }}
.meta code {{ background:#131a26; padding:1px 6px; border-radius:5px; }}
.cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(120px,1fr)); gap:12px; }}
.card {{ background:#111827; border:1px solid #1e293b; border-radius:12px; padding:14px 16px; }}
.card .n {{ font-size:26px; font-weight:700; }}
.card .l {{ font-size:11px; text-transform:uppercase; letter-spacing:.08em; color:#8b9bb4; }}
.risk {{ font-size:26px; font-weight:700; }}
.finding {{ background:#0f1622; border:1px solid #1e293b; border-left:4px solid #64748b;
  border-radius:12px; padding:18px 20px; margin-bottom:16px; }}
.finding.critical {{ border-left-color:#ef4444; }}
.finding.high {{ border-left-color:#f97316; }}
.finding.medium {{ border-left-color:#eab308; }}
.finding.low {{ border-left-color:#38bdf8; }}
.finding.info {{ border-left-color:#64748b; }}
.badge {{ display:inline-block; font-size:10px; font-weight:700; letter-spacing:.09em;
  text-transform:uppercase; padding:3px 8px; border-radius:999px; margin-right:8px; }}
.badge.critical {{ background:#451a1a; color:#fca5a5; }}
.badge.high {{ background:#431c0b; color:#fdba74; }}
.badge.medium {{ background:#3f3208; color:#fde68a; }}
.badge.low {{ background:#0b2f43; color:#7dd3fc; }}
.badge.info {{ background:#1e293b; color:#cbd5e1; }}
.finding h3 {{ margin:10px 0 8px; font-size:16px; }}
.kv {{ font-size:12.5px; color:#8b9bb4; margin:2px 0; }}
.kv b {{ color:#cbd5e1; font-weight:600; }}
pre {{ background:#070b12; border:1px solid #1e293b; border-radius:8px; padding:12px;
  overflow:auto; font-size:12px; line-height:1.5; color:#a5b4c8; white-space:pre-wrap;
  word-break:break-word; }}
details {{ margin-top:8px; }}
summary {{ cursor:pointer; color:#7dd3fc; font-size:12.5px; }}
p {{ line-height:1.6; font-size:14px; }}
footer {{ margin-top:40px; color:#64748b; font-size:12px; border-top:1px solid #1e293b; padding-top:16px; }}
</style>
</head>
<body><div class="wrap">
<header>
<h1>Informe de escaneo</h1>
<div class="meta">
Objetivo: <code>{target}</code><br>
Perfil: {profile} &middot; Escaneo: <code>{scan_id}</code><br>
Inicio: {started} &middot; Duracion: {duration} s &middot; Peticiones: {requests}
</div>
</header>
<h2>Resumen</h2>
<div class="cards">
<div class="card"><div class="risk">{risk}/100</div><div class="l">Riesgo ({level})</div></div>
{cards}
</div>
{tech}
<h2>Hallazgos ({total})</h2>
{findings}
{errors}
<footer>Generado por METAVISION &middot; Uso exclusivo en pruebas autorizadas. Valida cada hallazgo manualmente.</footer>
</div></body></html>
"""


def to_html(result: ScanResult) -> str:
    summary = result.summary()
    host = urlsplit(result.target).netloc or result.target
    cards = []
    for key, label in SEVERITY_LABEL.items():
        cards.append(
            f'<div class="card"><div class="n">{summary["counts"].get(key, 0)}</div>'
            f'<div class="l">{html_escape(label)}</div></div>'
        )
    tech = ""
    if result.technologies:
        tech = (
            "<h2>Tecnologias</h2><p>"
            + html_escape(", ".join(result.technologies))
            + "</p>"
        )
    findings_html = "".join(_finding_html(f) for f in result.sorted_findings())
    if not findings_html:
        findings_html = "<p>Sin hallazgos con los modulos seleccionados.</p>"
    errors = ""
    if result.errors:
        errors = "<h2>Errores y limitaciones</h2><ul>" + "".join(
            f"<li>{html_escape(e)}</li>" for e in result.errors
        ) + "</ul>"
    return _HTML_TEMPLATE.format(
        title=html_escape(host),
        target=html_escape(result.target),
        profile=html_escape(result.profile),
        scan_id=html_escape(result.scan_id),
        started=_fmt_time(result.started_at),
        duration=summary["duration_s"],
        requests=result.stats.requests,
        risk=summary["risk_score"],
        level=html_escape(summary["risk_level"]),
        cards="".join(cards),
        tech=tech,
        total=summary["total"],
        findings=findings_html,
        errors=errors,
    )


def _finding_html(f: Finding) -> str:
    d = f.to_dict()
    sev = d["severity"]
    evidence = ""
    if f.evidence:
        exchange = f.evidence[0]
        headers = "\n".join(
            f"{k}: {v}" for k, v in list(exchange.request_headers.items())[:14]
        )
        response_headers = "\n".join(
            f"{k}: {v}" for k, v in list(exchange.response_headers.items())[:14]
        )
        body = f"\n\n{exchange.request_body}" if exchange.request_body else ""
        evidence = (
            "<details><summary>Evidencia HTTP</summary><pre>"
            + html_escape(
                f"{exchange.method} {exchange.url}\n{headers}{body}\n\n"
                f"HTTP {exchange.status} ({exchange.elapsed_ms:.0f} ms)\n"
                f"{response_headers}\n\n{exchange.response_excerpt}"
            )
            + "</pre></details>"
        )
    poc = ""
    if f.poc:
        poc = f"<p class='kv'><b>PoC</b></p><pre>{html_escape(f.poc)}</pre>"
    payload = ""
    if f.payload:
        payload = f"<p class='kv'><b>Payload</b></p><pre>{html_escape(str(f.payload))}</pre>"
    impact = f"<p>{html_escape(f.impact)}</p>" if f.impact else ""
    remediation = (
        f"<p class='kv'><b>Remediacion:</b> {html_escape(f.remediation)}</p>"
        if f.remediation
        else ""
    )
    refs = ""
    if f.references:
        refs = (
            "<p class='kv'><b>Referencias:</b> "
            + html_escape(", ".join(f.references))
            + "</p>"
        )
    shots = ""
    if f.screenshots:
        shots = (
            "<p class='kv'><b>Capturas de evidencia:</b> "
            + html_escape(", ".join(f.screenshots))
            + "</p>"
        )
    return f"""
<div class="finding {sev}">
  <span class="badge {sev}">{html_escape(d['severity_label'])}</span>
  <span class="badge info">{html_escape(f.module)}</span>
  <h3>{html_escape(f.title)}</h3>
  <div class="kv"><b>URL:</b> {html_escape(f.url)}</div>
  {f'<div class="kv"><b>Parametro:</b> {html_escape(f.parameter or "")} ({f.method})</div>' if f.parameter else ''}
  <div class="kv"><b>Confianza:</b> {html_escape(d['confidence_label'])} &middot;
    <b>CVSS:</b> {d['cvss']} &middot; <b>CWE:</b> {html_escape(f.cwe or '-')} &middot;
    <b>OWASP:</b> {html_escape(f.owasp or '-')}</div>
  <p>{html_escape(f.description)}</p>
  {impact}
  {remediation}
  {payload}
  {poc}
  {shots}
  {evidence}
  {refs}
</div>"""


def save_reports(result: ScanResult, outdir: str | Path) -> dict[str, str]:
    directory = Path(outdir)
    directory.mkdir(parents=True, exist_ok=True)
    host = re.sub(r"[^A-Za-z0-9_.-]+", "-", urlsplit(result.target).netloc or "target")
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(result.started_at))
    base = directory / f"metavision-{host}-{stamp}"
    paths = {
        "json": str(base) + ".json",
        "markdown": str(base) + ".md",
        "html": str(base) + ".html",
    }
    Path(paths["json"]).write_text(to_json(result), encoding="utf-8")
    Path(paths["markdown"]).write_text(to_markdown(result), encoding="utf-8")
    Path(paths["html"]).write_text(to_html(result), encoding="utf-8")
    return paths


def _fmt_time(timestamp: float | None) -> str:
    if not timestamp:
        return "-"
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(timestamp))
