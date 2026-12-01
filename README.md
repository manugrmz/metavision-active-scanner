# METAVISION

<p align="center">
  <img src="metavision/api/static/metavision-logo.jpg" alt="Logotipo de METAVISION" width="420">
</p>

**Escáner de vulnerabilidades web orientado a seguridad ofensiva**, con confirmación de hallazgos, pruebas de concepto reproducibles, API REST y dashboard en tiempo real.

> ⚠️ **Uso exclusivamente autorizado.** METAVISION envía payloads activos (XSS, SQLi, SSRF, LFI, SSTI, inyección de comandos). Solo debe ejecutarse contra sistemas sobre los que exista **autorización escrita y explícita**. El uso fuera del alcance autorizado puede ser ilegal y causar daños.

---

## Estructura del repositorio

| Elemento | Contenido |
|---|---|
| `lab/` | Aplicación vulnerable local para practicar y validar detecciones en un entorno controlado. |
| `metavision/` | Código principal: CLI, motor de escaneo, módulos, API y dashboard. |
| `tests/` | Pruebas automatizadas de módulos, API, alcance, informes y laboratorio. |
| `.gitignore` | Archivos locales que Git debe excluir, como bases de datos e informes generados. |
| `LICENSE` | Términos de uso y distribución del proyecto (MIT). |
| `README.md` | Guía de instalación, uso, arquitectura y límites de seguridad. |
| `pyproject.toml` | Metadatos del paquete, dependencias, extras y configuración de herramientas. |

---

## Qué hace

| Módulo | Qué comprueba | Confirmación |
|---|---|---|
| `tech` | Stack, CMS, frameworks y versiones desactualizadas | Firmas + probes |
| `headers` | CSP, HSTS, X-Frame-Options, MIME sniffing, fugas de versión | Respuesta raíz |
| `tls` | Caducidad, autofirmado, cadena no confiable, TLS &lt; 1.2 | Handshake real |
| `cookies` | Flags `Secure`, `HttpOnly`, `SameSite` en cookies de sesión | `Set-Cookie` |
| `cors` | Origen reflejado con credenciales, `null`, wildcard | Petición con `Origin` |
| `exposure` | `.env`, `.git`, backups SQL/ZIP, phpinfo, Actuator, Swagger… | Firma de contenido |
| `discovery` | Rutas y paneles con wordlist, calibración de soft-404 y listados | HTTP 200/401/403 |
| `csrf` | Formularios POST sin token anti-CSRF | Análisis del crawl |
| `redirect` | Redirecciones abiertas | `Location` externo |
| `lfi` | Path traversal y LFI (Linux/Windows, wrappers PHP) | Contenido del fichero |
| `ssti` | Jinja2, Twig, Freemarker, ERB… | Evaluación aritmética |
| `xss` | XSS reflejado en query y formularios + sinks DOM | Solo si el DOM resultante es ejecutable |
| `sqli` | SQLi error-based, boolean-based y time-based | Error SQL / diferencias / delay |
| `ssrf` | SSRF con callback out-of-band y metadata cloud | Listener OOB propio |
| `cmdi` | Inyección de comandos time-based y OOB | Delay / callback |

Cada hallazgo incluye **severidad, confianza, CWE, OWASP, CVSS, evidencia HTTP cruda (petición + respuesta) y un PoC con `curl`** listo para reproducir. Los payloads intentan limitar el impacto, pero las pruebas activas no son inocuas: algunas pruebas POST pueden crear registros temporales y otras pueden provocar esperas o callbacks. Úsalo solo en entornos de prueba o con el alcance y los efectos acordados con el propietario.

### Capacidades avanzadas

- **Navegador real (Playwright)**: renderiza SPAs, descubre enlaces/forms generados por JavaScript y **confirma el XSS ejecutando la página** y detectando el diálogo real. Con `--screenshots` guarda capturas de evidencia.
- **Escaneo autenticado**: login por formulario o JSON, cookies de sesión persistentes y verificación con `--login-check`. También `--basic-auth`.
- **OpenAPI/Swagger**: importa el contrato e inyecta en **query, path params y bodies JSON**, aunque el crawl no descubra esas rutas.
- **Wordlists**: descubrimiento de rutas con calibración de soft-404 y la lista incluida (`--wordlist common`).
- **Retest y triaje**: compara dos escaneos (nuevos/corregidos/persistentes) y marca hallazgos como confirmado, falso positivo o corregido desde el dashboard o la API.
- **PDF**: `--pdf` imprime el informe HTML con Chromium.

---

## Instalación

```powershell
python -m pip install -e "."
# desarrollo y pruebas:
python -m pip install -e ".[dev]"
```

Python 3.11+ (probado en 3.14 / Windows 11).

Para habilitar el navegador real y la importación OpenAPI:

```powershell
python -m pip install -e ".[browser,openapi]"
python -m playwright install chromium
```

---

## Uso rápido

### 1. Escaneo por CLI

```powershell
python -m metavision scan https://objetivo-autorizado.example --authorized --profile normal -o reports
```

Salida: resumen por severidad, riesgo global, listado de hallazgos y tres informes (`JSON`, `Markdown`, `HTML` autocontenido) en `reports/`.

Opciones habituales:

```powershell
# Perfil agresivo, más profundidad y concurrencia
python -m metavision scan https://target.example --authorized --profile aggressive --max-pages 80

# Autenticado, con cabeceras y cookies de sesión
python -m metavision scan https://target.example --authorized `
  --header "Authorization: Bearer <token>" --cookie "session=<valor>"

# Solo módulos concretos, sin pruebas ciegas por tiempo
python -m metavision scan https://target.example --authorized `
  --modules xss,sqli,ssrf,exposure --no-time-based

# A través de Burp/ZAP
python -m metavision scan https://target.example --authorized --proxy http://127.0.0.1:8080

# Navegador real + capturas + PDF (SPA y XSS verificado)
python -m metavision scan https://target.example --authorized --browser --screenshots --pdf

# Escaneo autenticado
python -m metavision scan https://target.example --authorized `
  --login-url https://target.example/login `
  --login-data "user=admin,password=secreto" --login-check "Mi cuenta"

# Wordlist + OpenAPI
python -m metavision scan https://target.example --authorized `
  --wordlist common --openapi https://target.example/openapi.json

# Comparar dos informes
python -m metavision diff reports/metavision-target-viejo.json reports/metavision-target-nuevo.json

# Listar módulos
python -m metavision modules
```

Si no pasas `--authorized`, el escaneo **no se ejecuta** (o usa `METAVISION_AUTHORIZED=1`).

### 2. API + dashboard

```powershell
python -m metavision serve --host 127.0.0.1 --port 8000
```

Abre <http://127.0.0.1:8000>. El dashboard permite lanzar escaneos, ver el progreso en vivo (SSE), filtrar hallazgos por severidad/módulo/texto y descargar los informes.

| Método | Ruta | Descripción |
|---|---|---|
| `GET` | `/api/health` | Estado y contadores |
| `GET` | `/api/modules` | Catálogo de módulos |
| `GET` | `/api/profiles` | Perfiles disponibles |
| `POST` | `/api/scans` | Crea y lanza un escaneo (`authorized: true` obligatorio) |
| `GET` | `/api/scans` | Lista de escaneos |
| `GET` | `/api/scans/{id}` | Detalle + resultado completo |
| `GET` | `/api/scans/{id}/findings` | Hallazgos (`?severity=critical`) con estado de triaje |
| `PATCH` | `/api/scans/{id}/findings/{fp}` | Marca `confirmed`, `false_positive`, `fixed` o `accepted` |
| `GET` | `/api/scans/{id}/diff?against={otro}` | Nuevos / corregidos / persistentes entre dos escaneos |
| `GET` | `/api/scans/{id}/events` | Stream SSE de progreso |
| `GET` | `/api/scans/{id}/report.{json,html,md}` | Descarga de informes |
| `DELETE` | `/api/scans/{id}` | Cancela y borra |

Ejemplo:

```powershell
$body = @{
  target = "https://objetivo-autorizado.example"
  profile = "normal"
  authorized = $true
  modules = @("xss","sqli","ssrf","exposure")
} | ConvertTo-Json

Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/scans `
  -ContentType application/json -Body $body
```

Variables de entorno: `METAVISION_DB` (ruta SQLite, por defecto `metavision.db`) y `METAVISION_API_TOKEN` (si se define, exige cabecera `x-api-token`).

### 3. Laboratorio vulnerable incluido

`lab/vulnerable_app.py` es una app **deliberadamente vulnerable** (solo local) con XSS, SQLi, SSRF, open redirect, LFI, SSTI, CORS, CSRF y exposición de ficheros. Sirve para validar el escáner sin salir de tu máquina:

```powershell
# Terminal 1
python -m uvicorn lab.vulnerable_app:app --host 127.0.0.1 --port 8010

# Terminal 2
python -m metavision scan http://127.0.0.1:8010 --allow-private --authorized --no-time-based
```

Resultado esperado en el laboratorio (escaneo completo con navegador, wordlist y OpenAPI): **31 hallazgos, 6 críticas y 9 altas** (riesgo 100/100), incluyendo SQLi por query y por path, XSS reflejado verificado en navegador, SSRF confirmado por callback, LFI de `win.ini`, SSTI, `.env`/`.git`/`backup.sql` expuestos, rutas descubiertas por wordlist, CORS con credenciales, open redirect y CSRF.

---

## Cómo detecta (no solo escupe payloads)

- **SQLi**: error-based por firmas de motor; boolean-based comparando respuestas `1=1` vs `1=2` con similitud difflib; time-based con doble confirmación y umbral de 75 % del delay.
- **XSS**: reflexión sin codificar + respuesta `text/html` (evita falsos positivos en JSON/texto plano); heurística de sinks DOM.
- **SSRF**: listener HTTP out-of-band propio con tokens únicos; el callback demuestra que el servidor inició la conexión. Además busca firmas de metadata cloud y `file://`.
- **LFI**: lecturas de `/etc/passwd`, `win.ini`, `web.xml` y wrappers `php://filter` en base64.
- **SSTI**: evalúa `{{7*7}}` y comprueba que aparece `49` **y no** el payload literal, comparando contra la respuesta base.
- **CMDi**: delay medible confirmado dos veces + callback OOB.

**Deduplicación** por huella (módulo + host + ruta + parámetro + título), conservando la evidencia de mayor confianza.

---

## Arquitectura

```
metavision/
├── cli.py             # CLI (scan / diff / serve / modules)
├── engine.py          # orquestación, perfiles, auth, navegador, dedupe
├── scope.py           # guard de alcance (hosts, IPs privadas, exclusiones)
├── http.py            # cliente async: rate limit, concurrencia, evidencias
├── crawler.py         # BFS, enlaces, formularios, rutas embebidas en JS
├── browser.py         # Chromium: SPA, XSS real, capturas y PDF
├── openapi.py         # importación de specs (query/path/body JSON)
├── oob.py             # listener out-of-band para SSRF/CMDi ciegos
├── diff.py            # comparación de escaneos por huella
├── payloads.py        # payloads y firmas de detección
├── report.py          # informes JSON / Markdown / HTML
├── wordlists/         # wordlist incluida (common.txt)
├── modules/           # 15 módulos de detección
└── api/
    ├── server.py      # FastAPI, SSE, triaje, diff, descargas
    ├── store.py       # persistencia SQLite (scans + triaje)
    └── static/        # dashboard (HTML + CSS + JS, sin build)
lab/vulnerable_app.py  # laboratorio de validación
tests/                 # 42 pruebas unitarias + e2e
```

**Garantías de seguridad del propio escáner:**

1. La CLI y la API requieren una confirmación explícita (`--authorized` / `authorized=true`). La herramienta no verifica por sí misma que exista autorización legal.
2. Guard de alcance en **cada** petición: solo hosts permitidos, bloqueo de IPs privadas/loopback salvo `--allow-private`, y patrones de exclusión.
3. Rate limiting por host y concurrencia acotada.
4. Sin seguimiento automático de redirecciones (evita salir del objetivo).
5. Credenciales redactadas en las evidencias.
6. Payloads diseñados para limitar impacto; algunas pruebas POST pueden crear registros temporales. Revisa las limitaciones antes de escanear.

---

## Perfiles

| Perfil | Páginas | Profundidad | RPS | Time-based |
|---|---:|---:|---:|---|
| `safe` | 12 | 1 | 4 | No |
| `normal` | 30 | 2 | 8 | Sí |
| `aggressive` | 80 | 3 | 16 | Sí |

`--no-time-based` desactiva las pruebas ciegas por tiempo (más rápido y silencioso).

---

## Tests

```powershell
python -m pytest -q
```

42 pruebas: alcance, utilidades, informes, OpenAPI, diff y contexto XSS, más **e2e** contra el laboratorio que cubren XSS, SQLi (query y path), SSRF con callback real, LFI, SSTI, exposición, CORS, CSRF, open redirect, **login autenticado**, **wordlist**, **importación OpenAPI**, **verificación de XSS en Chromium con captura** y el flujo completo de la API (crear, consultar, triaje, diff, informes, borrar).

---

## Limitaciones conocidas

- El crawler HTTP no ejecuta JavaScript; con `--browser` se renderizan hasta N páginas y se amplía la superficie, pero no es un crawler de navegador completo.
- El navegador solo verifica XSS por `GET` (no reproduce envíos POST).
- No hay evasión de WAF ni motor de fuzzing adaptativo (fuera del alcance de esta versión).
- Las pruebas time-based pueden verse afectadas por latencia; se confirman con doble medición.
- El OOB integrado escucha en local. Para objetivos remotos hay que exponerlo (`--oob-public-host`) o usar un VPS/ngrok.
- Los formularios POST se envían con payloads de prueba: pueden crear registros temporales. Úsalo solo en entornos de prueba o con autorización para modificar datos.
- Las wordlists grandes multiplican las peticiones: ajusta `--wordlist-limit` y el perfil.

---

## Aviso legal

Esta herramienta se distribuye con fines educativos y de auditoría profesional. El autor no se responsabiliza del uso indebido. Antes de escanear:

1. Ten autorización escrita del propietario del sistema.
2. Define el alcance (hosts, entornos, ventanas horarias).
3. Acuerda el tratamiento de datos y la no destrucción de información.

Si encuentras una vulnerabilidad real: repórtala de forma responsable al propietario.
