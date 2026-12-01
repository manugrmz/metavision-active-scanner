# Laboratorio local

`vulnerable_app.py` levanta una aplicación deliberadamente vulnerable para practicar y validar METAVISION en local. Incluye casos de XSS, SQLi, SSRF, redirecciones abiertas, LFI, SSTI, CORS, CSRF y ficheros expuestos.

La aplicación es solo para pruebas controladas. Ejecútala ligada a loopback:

```powershell
python -m uvicorn lab.vulnerable_app:app --host 127.0.0.1 --port 8010
```

`files/` contiene recursos de ejemplo utilizados por algunos casos del laboratorio.
