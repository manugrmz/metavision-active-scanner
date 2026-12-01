# Pruebas

Esta carpeta contiene las pruebas automatizadas del proyecto:

- `test_api.py`, `test_auth.py`: API y autenticación.
- `test_browser.py`, `test_xss_context.py`: navegación y contexto de XSS.
- `test_discovery.py`, `test_openapi.py`, `test_openapi_e2e.py`: descubrimiento e importación de contratos OpenAPI.
- `test_scope.py`, `test_utils.py`: límites de alcance y utilidades.
- `test_report.py`, `test_diff.py`: informes y comparación de escaneos.
- `test_e2e.py`: integración con el laboratorio local.
- `conftest.py`: configuración y fixtures compartidos.

Instala las dependencias de desarrollo con `python -m pip install -e ".[dev]"` y consulta el README principal para más detalles.
