# Paquete METAVISION

Este directorio contiene el escáner y sus interfaces. Los puntos de entrada son `cli.py` y `__main__.py`.

| Archivo o carpeta | Función |
|---|---|
| `engine.py`, `scope.py`, `http.py`, `crawler.py` | Orquestación, límites de alcance, peticiones y rastreo. |
| `modules/` | Comprobaciones de seguridad por tipo de vulnerabilidad. |
| `api/` | API REST, persistencia y archivos estáticos del dashboard. |
| `browser.py`, `openapi.py`, `oob.py` | Navegación con Chromium, importación OpenAPI y callbacks fuera de banda. |
| `models.py`, `payloads.py`, `report.py`, `diff.py`, `utils.py` | Modelos, pruebas, informes, comparación y utilidades. |
| `wordlists/` | Listas de rutas incluidas para descubrimiento. |

Usa el escáner únicamente contra objetivos con autorización explícita y dentro del alcance acordado. Consulta el README de la raíz para instalación y comandos.
