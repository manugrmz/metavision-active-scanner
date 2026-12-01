"""El detector XSS debe distinguir reflexion de ejecucion real (contexto DOM)."""

from __future__ import annotations

from metavision.modules.xss import _executable_reflection

MARK = "METAVISION9f3a"


def test_meta_content_no_es_ejecutable():
    payload = f"javascript:alert('{MARK}')"
    body = (
        '<meta property="og:title" '
        f'content="Busqueda: &quot;javascript:alert(&#39;{MARK}&#39;)&quot;">'
    )
    assert _executable_reflection(body, payload, MARK) is False


def test_data_attribute_no_es_ejecutable():
    payload = f"javascript:alert('{MARK}')"
    body = f'<div data-query="javascript:alert(\'{MARK}\')">x</div>'
    assert _executable_reflection(body, payload, MARK) is False


def test_href_javascript_es_ejecutable():
    payload = f"javascript:alert('{MARK}')"
    body = f'<a href="javascript:alert(\'{MARK}\')">x</a>'
    assert _executable_reflection(body, payload, MARK) is True


def test_href_con_entidades_es_ejecutable():
    payload = f"javascript:alert('{MARK}')"
    body = f'<a href="javascript:alert(&#39;{MARK}&#39;)">x</a>'
    assert _executable_reflection(body, payload, MARK) is True


def test_script_en_texto_es_ejecutable():
    payload = f'<script>alert("{MARK}")</script>'
    body = f"<html><body><p>{payload}</p></body></html>"
    assert _executable_reflection(body, payload, MARK) is True


def test_script_escapado_no_es_ejecutable():
    payload = f'<script>alert("{MARK}")</script>'
    body = '<p>&lt;script&gt;alert("METAVISION9f3a")&lt;/script&gt;</p>'
    assert _executable_reflection(body, payload, MARK) is False


def test_script_dentro_de_atributo_no_es_ejecutable():
    payload = f'<script>alert("{MARK}")</script>'
    body = f'<a href="{payload}">x</a>'
    assert _executable_reflection(body, payload, MARK) is False


def test_script_dentro_de_textarea_no_es_ejecutable():
    payload = f'<script>alert("{MARK}")</script>'
    body = f"<textarea>{payload}</textarea>"
    assert _executable_reflection(body, payload, MARK) is False


def test_svg_onload_es_ejecutable():
    payload = f'"><svg/onload=alert("{MARK}")>'
    body = f'<input value="{payload}">'
    assert _executable_reflection(body, payload, MARK) is True


def test_img_onerror_es_ejecutable():
    payload = f"'><img src=x onerror=alert('{MARK}')>"
    body = f"<div>{payload}</div>"
    assert _executable_reflection(body, payload, MARK) is True
