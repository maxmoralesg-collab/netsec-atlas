"""Pruebas del frontend: sintaxis ES, CSP y ausencia de codigo inline.

El frontend no lo cubre la suite del backend, asi que estos tests evitan que un
error de sintaxis en los modulos ES llegue a produccion sin que nadie lo note.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
JS_DIR = PROJECT_ROOT / "frontend" / "js"
INDEX_HTML = PROJECT_ROOT / "frontend" / "index.html"
NODE = shutil.which("node")


def js_files() -> list[Path]:
    return sorted(JS_DIR.glob("*.js"))


def test_hay_modulos_es_en_el_frontend():
    assert js_files(), "El frontend debe incluir modulos ES"


def test_los_modulos_js_no_empiezan_con_docstring_de_python():
    """Un docstring de Python es sintaxis invalida en JavaScript."""
    for path in js_files():
        text = path.read_text(encoding="utf-8").lstrip()
        assert not text.startswith('"""'), f"{path.name} empieza con un docstring de Python"


def test_los_modulos_js_no_usan_palabras_reservadas_de_js():
    """'interface' es palabra reservada en modo estricto (modulos ES)."""
    reserved = re.compile(r"\((interface|package|private|protected|public)\)\s*=>")
    for path in js_files():
        text = path.read_text(encoding="utf-8")
        match = reserved.search(text)
        assert match is None, f"{path.name} usa la palabra reservada {match.group(1) if match else ''}"


@pytest.mark.skipif(NODE is None, reason="Node.js no esta disponible en esta maquina")
def test_sintaxis_de_los_modulos_js(tmp_path):
    """node --check detecta errores de sintaxis que el navegador reportaria en runtime."""
    for path in js_files():
        destino = tmp_path / (path.stem + ".mjs")
        destino.write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
        resultado = subprocess.run(
            [NODE, "--check", str(destino)],
            capture_output=True,
            text=True,
        )
        assert resultado.returncode == 0, f"{path.name} no parsea:\n{resultado.stderr}"


def test_el_html_no_tiene_script_inline():
    """La CSP no permite 'unsafe-inline': los scripts deben ir por src."""
    html = INDEX_HTML.read_text(encoding="utf-8")
    for atributos, cuerpo in re.findall(r"<script([^>]*)>(.*?)</script>", html, re.S):
        assert "src=" in atributos, f"Script inline no permitido: {atributos}"
        assert cuerpo.strip() == "", "El cuerpo de un script externo debe estar vacio"


def test_el_html_no_tiene_style_inline():
    html = INDEX_HTML.read_text(encoding="utf-8")
    for cuerpo in re.findall(r"<style[^>]*>(.*?)</style>", html, re.S):
        assert cuerpo.strip() == "", "La CSP no permite estilos inline"


def test_todos_los_modulos_js_son_alcanzables_desde_main():
    """index.html carga main.js y el resto se encadena por import ES."""
    html = INDEX_HTML.read_text(encoding="utf-8")
    assert "/js/main.js" in html, "index.html debe cargar el modulo principal"

    imports: dict[str, list[str]] = {}
    for path in js_files():
        text = path.read_text(encoding="utf-8")
        imports[path.name] = re.findall(r"from\s+[\"']\./([A-Za-z0-9_\-]+\.js)[\"']", text)

    for origen, destinos in imports.items():
        for destino in destinos:
            assert (JS_DIR / destino).exists(), f"{origen} importa {destino}, que no existe"

    alcanzables: set[str] = set()
    pendientes = ["main.js"]
    while pendientes:
        actual = pendientes.pop()
        if actual in alcanzables:
            continue
        alcanzables.add(actual)
        pendientes.extend(imports.get(actual, []))
    for path in js_files():
        assert path.name in alcanzables, f"{path.name} no es alcanzable desde main.js"


def test_la_csp_autoriza_la_hoja_de_estilos_de_cytoscape():
    from backend.api.main import CSP

    assert "unsafe-inline" not in CSP
    assert "unsafe-eval" not in CSP
    assert "sha256-pgvDUBa4IjFA2yuSJ2cqcyxmNYJMborsd0ORcRv9vw8=" in CSP


def test_el_modulo_de_iconos_define_todos_los_roles():
    text = (JS_DIR / "icons.js").read_text(encoding="utf-8")
    for role in ("firewall", "router", "branch_router", "core_switch",
                 "distribution_switch", "access_switch", "server", "host", "cloud"):
        assert role in text, f"Falta el icono del rol {role}"


def test_los_iconos_se_compilan_en_base64():
    text = (JS_DIR / "icons.js").read_text(encoding="utf-8")
    assert "data:image/svg+xml;base64," in text
    assert "btoa" in text


def test_el_data_uri_se_compila_en_base64_y_no_urlencode():
    """Un Data URI con espacios rompe: debe ir en base64, no urlencoded."""
    text = (JS_DIR / "icons.js").read_text(encoding="utf-8")
    assert "data:image/svg+xml;base64," in text
    assert "encodeURIComponent" not in text
    assert "btoa" in text


def test_el_frontend_no_usa_estilos_inline_por_setattribute():
    """La CSP no permite 'unsafe-inline': los anchos se escriben por CSSOM."""
    for path in js_files():
        text = path.read_text(encoding="utf-8")
        assert 'setAttribute("style"' not in text, f"{path.name} escribe style attribute"


def test_el_panel_de_diagnosticos_expone_los_atributos_de_verificacion():
    html = INDEX_HTML.read_text(encoding="utf-8")
    for atributo in ("data-nodes", "data-links", "data-alerts", "data-errors", "data-ready"):
        assert atributo in html, f"Falta {atributo} en el panel de diagnostico"
    assert 'id="inspector"' in html
    assert "data-inspector-open" in html
