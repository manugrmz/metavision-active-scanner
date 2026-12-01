"""Laboratorio DELIBERADAMENTE vulnerable para validar METAVISION.

Solo escucha en 127.0.0.1 y no debe desplegarse nunca en produccion.
Cada endpoint reproduce una vulnerabilidad concreta y permite comprobar que
los modulos del escaner detectan y confirman el fallo.
"""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

import httpx
from fastapi import FastAPI, Form, Request
from fastapi.responses import (
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
)
from jinja2 import Template
from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parent / "files"
BASE_DIR.mkdir(exist_ok=True)
(BASE_DIR / "readme.txt").write_text("Fichero de ejemplo del laboratorio METAVISION.\n", encoding="utf-8")

app = FastAPI(title="METAVISION Lab", docs_url=None, redoc_url=None)

_conn = sqlite3.connect(":memory:", check_same_thread=False)
_conn.execute("CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL)")
for _id, _name, _price in [
    (1, "Teclado", 49.9),
    (2, "Raton", 19.9),
    (3, "Monitor", 199.0),
]:
    _conn.execute("INSERT INTO products VALUES (?, ?, ?)", (_id, _name, _price))
_conn.commit()


@app.middleware("http")
async def insecure_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Server"] = "METAVISION-Lab/0.1"
    response.headers["X-Powered-By"] = "Python/FastAPI"
    response.headers.append("set-cookie", "session=lab-demo; Path=/")
    return response


ROOT = """<!doctype html><html><head><title>METAVISION Lab</title></head><body>
<h1>METAVISION Lab - aplicacion intencionadamente vulnerable</h1>
<p>Solo para pruebas locales de METAVISION.</p>
<ul>
  <li><a href="/search?q=test">Buscar</a></li>
  <li><a href="/product?id=1">Producto</a></li>
  <li><a href="/fetch?url=http://example.com">Fetch remoto</a></li>
  <li><a href="/redirect?next=/">Redireccion</a></li>
  <li><a href="/download?file=readme.txt">Descargar</a></li>
  <li><a href="/welcome?name=Mundo">Bienvenida</a></li>
  <li><a href="/login">Login</a></li>
  <li><a href="/meta?q=test">Meta/JSON</a></li>
  <li><a href="/link?to=/">Enlace</a></li>
  <li><a href="/item/1">Item</a></li>
  <li><a href="/private?msg=hola">Privado</a></li>
  <li><a href="/api/data">API data</a></li>
</ul>
<form action="/search" method="get"><input name="q" value=""><button>Buscar</button></form>
<form action="/login" method="post">
  <input name="user" placeholder="usuario">
  <input name="password" type="password" placeholder="clave">
  <button>Entrar</button>
</form>
</body></html>"""


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return ROOT


# --------------------------------------------------------------- XSS
@app.get("/search", response_class=HTMLResponse)
def search(q: str = "") -> str:
    return f"""<html><body><h1>Resultados</h1>
<p>Buscando: {q}</p><a href="/">volver</a></body></html>"""


# --------------------------------------------------------------- SQLi
@app.get("/product", response_class=HTMLResponse)
def product(id: str = "1"):
    try:
        rows = _conn.execute(
            f"SELECT id, name, price FROM products WHERE id = {id}"
        ).fetchall()
    except Exception as exc:  # noqa: BLE001 - se expone a proposito
        return PlainTextResponse(f"sqlite3.OperationalError: {exc}", status_code=500)
    if not rows:
        return PlainTextResponse("Producto no encontrado", status_code=404)
    row = rows[0]
    return f"<html><body><h1>{row[1]}</h1><p>Precio: {row[2]} EUR</p></body></html>"


# --------------------------------------------------------------- SSRF
@app.get("/fetch", response_class=PlainTextResponse)
def fetch(url: str = ""):
    if not url:
        return PlainTextResponse("Falta el parametro url", status_code=400)
    try:
        response = httpx.get(url, timeout=5.0, follow_redirects=False)
        return PlainTextResponse(response.text[:5000])
    except Exception as exc:  # noqa: BLE001
        return PlainTextResponse(f"fetch error: {type(exc).__name__}", status_code=502)


# ------------------------------------------------------- open redirect
@app.get("/redirect")
def redirect(next: str = "/"):
    return RedirectResponse(url=next, status_code=302)


# --------------------------------------------------------------- LFI
@app.get("/download", response_class=PlainTextResponse)
def download(file: str = "readme.txt"):
    path = os.path.join(BASE_DIR, file)
    try:
        data = Path(path).read_bytes()
    except OSError:
        return PlainTextResponse("No encontrado", status_code=404)
    return PlainTextResponse(data.decode("utf-8", "replace")[:20000])


# --------------------------------------------------------------- SSTI
@app.get("/welcome", response_class=HTMLResponse)
def welcome(name: str = "Mundo") -> str:
    rendered = Template("Hola " + name).render()
    return f"<html><body><h1>{rendered}</h1><a href='/'>volver</a></body></html>"


# ------------------------------------- XSS falso positivo por contexto
@app.get("/meta", response_class=HTMLResponse)
def meta(q: str = ""):
    """Refleja el parametro crudo en data-query/meta: NO es ejecutable.

    Reproduce el falso positivo tipico de un eco en meta content/JSON.
    """
    safe = q.replace("<", "&lt;").replace(">", "&gt;")
    return f"""<html><head>
<meta property="og:title" content="Busqueda: {safe}">
</head><body><div data-query="{safe}">Resultados para {safe}</div>
<a href="/">volver</a></body></html>"""


@app.get("/link", response_class=HTMLResponse)
def link(to: str = "/"):
    """Atributo href sin escapar: javascript: si es explotable."""
    return f'<html><body><a href="{to}">Ir</a> <a href="/">volver</a></body></html>'


# --------------------------------------------------------------- CORS
@app.get("/api/data")
def api_data(request: Request):
    origin = request.headers.get("origin", "")
    response = JSONResponse({"users": [{"id": 1, "email": "admin@lab.test"}]})
    if origin:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
    return response


# --------------------------------------------------------------- CSRF
@app.get("/login", response_class=HTMLResponse)
def login_form() -> str:
    return """<html><body><h1>Acceso</h1>
<form action="/login" method="post">
  <input name="user"><input name="password" type="password">
  <button>Entrar</button>
</form></body></html>"""


@app.post("/login", response_class=HTMLResponse)
def login(user: str = Form(""), password: str = Form("")):  # noqa: ARG001
    return f"""<html><body><h1>Bienvenido {user}</h1>
<p>Sesion iniciada</p><a href="/">volver</a></body></html>"""


# ------------------------------------------------------- autenticacion
class SearchBody(BaseModel):
    q: str = ""


@app.post("/auth/login", response_class=HTMLResponse)
def auth_login(
    request: Request,
    user: str = Form(""),
    password: str = Form(""),
):
    if user == "admin" and password == "secreto":
        response = HTMLResponse(
            "<html><body><h1>Panel</h1><p>Sesion iniciada correctamente</p>"
            "<a href='/private'>Privado</a></body></html>"
        )
        response.set_cookie("auth", "1", httponly=True, samesite="lax")
        return response
    return HTMLResponse("<html><body>Credenciales invalidas</body></html>", status_code=401)


@app.get("/private", response_class=HTMLResponse)
def private(request: Request, msg: str = "hola"):
    if request.cookies.get("auth") != "1":
        return PlainTextResponse("No autorizado", status_code=401)
    return f"""<html><body><h1>Zona privada</h1>
<p>Mensaje: {msg}</p><p>Datos internos: clientes=42</p>
<a href="/">volver</a></body></html>"""


@app.post("/api/search", response_class=HTMLResponse)
def api_search(body: SearchBody):
    return f"<html><body><h1>Resultados API</h1><p>{body.q}</p></body></html>"


@app.get("/item/{item_id}", response_class=HTMLResponse)
def item(item_id: str):
    try:
        rows = _conn.execute(
            f"SELECT id, name, price FROM products WHERE id = {item_id}"
        ).fetchall()
    except Exception as exc:  # noqa: BLE001 - se expone a proposito
        return PlainTextResponse(f"sqlite3.OperationalError: {exc}", status_code=500)
    if not rows:
        return PlainTextResponse("Item no encontrado", status_code=404)
    row = rows[0]
    return f"<html><body><h1>{row[1]}</h1><p>Precio: {row[2]} EUR</p></body></html>"


# ------------------------------------------------------- exposicion
@app.get("/.env", response_class=PlainTextResponse)
def dotenv():
    return "APP_KEY=base64:labfakekey\nDB_PASSWORD=hunter2\nSECRET_KEY=labsecret\n"


@app.get("/.git/HEAD", response_class=PlainTextResponse)
def git_head():
    return "ref: refs/heads/main\n"


@app.get("/backup.sql", response_class=PlainTextResponse)
def backup_sql():
    return "CREATE TABLE users (id int, email text, password text);\nINSERT INTO users VALUES (1,'a@b.c','x');\n"


@app.get("/robots.txt", response_class=PlainTextResponse)
def robots():
    return "User-agent: *\nDisallow: /admin\nDisallow: /backup.sql\n"


@app.get("/admin", response_class=PlainTextResponse)
def admin():
    return PlainTextResponse("Solo administradores", status_code=403)


if __name__ == "__main__":  # pragma: no cover
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8001, log_level="info")
