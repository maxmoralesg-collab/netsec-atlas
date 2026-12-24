"""Pruebas del frontend: sintaxis ES, CSP, coherencia del DOM y arranque.

El frontend no lo cubre la suite del backend, asi que estos tests evitan que un
error de sintaxis, un id desincronizado o un modulo que no arranca lleguen a
produccion sin que nadie lo note.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
JS_DIR = PROJECT_ROOT / "frontend" / "js"
INDEX_HTML = PROJECT_ROOT / "frontend" / "index.html"
NODE = shutil.which("node")

sys.path.insert(0, str(PROJECT_ROOT / "scripts"))
from verify_frontend import find_browser  # noqa: E402


def js_files() -> list[Path]:
    return sorted(JS_DIR.glob("*.js"))


def js_text(name: str) -> str:
    return (JS_DIR / name).read_text(encoding="utf-8")


def html_text() -> str:
    return INDEX_HTML.read_text(encoding="utf-8")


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
    html = html_text()
    for atributos, cuerpo in re.findall(r"<script([^>]*)>(.*?)</script>", html, re.S):
        assert "src=" in atributos, f"Script inline no permitido: {atributos}"
        assert cuerpo.strip() == "", "El cuerpo de un script externo debe estar vacio"


def test_el_html_no_tiene_style_inline():
    html = html_text()
    for cuerpo in re.findall(r"<style[^>]*>(.*?)</style>", html, re.S):
        assert cuerpo.strip() == "", "La CSP no permite estilos inline"


def test_todos_los_modulos_js_son_alcanzables_desde_main():
    """index.html carga main.js y el resto se encadena por import ES."""
    html = html_text()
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


def test_main_cablea_los_modulos_del_workspace():
    """El rediseño (paneles, inventario, iconos) debe quedar conectado a main.js."""
    main = js_text("main.js")
    for modulo in ("panels.js", "inventory.js", "icons.js"):
        assert modulo in main, f"main.js no importa {modulo}"
    assert "new PanelLayout(" in main, "main.js no instancia el layout de paneles"
    assert "new InventoryPanel(" in main, "main.js no instancia el panel de inventario"


def test_los_ids_que_usa_el_frontend_existen_en_el_html():
    """Regresion del arranque: un id desincronizado rompe el modulo que lo usa.

    Ese fallo abortaba main.js entero (el copiloto buscaba '#copilot', que el
    rediseño habia dejado de publicar) y la interfaz no cargaba.
    """
    html = html_text()
    ids_publicados = set(re.findall(r"id=\"([A-Za-z0-9_\-]+)\"", html))

    ids_creados_en_js: set[str] = set()
    for path in js_files():
        ids_creados_en_js.update(
            re.findall(r"\.id\s*=\s*[\"']([A-Za-z0-9_\-]+)[\"']", path.read_text(encoding="utf-8"))
        )

    faltantes: dict[str, str] = {}
    for path in js_files():
        text = path.read_text(encoding="utf-8")
        usados = set(re.findall(r"getElementById\(\s*[\"']([A-Za-z0-9_\-]+)[\"']", text))
        usados.update(re.findall(r"querySelector(?:All)?\(\s*[\"']#([A-Za-z0-9_\-]+)[\"']", text))
        for identificador in sorted(usados):
            if identificador in ids_publicados or identificador in ids_creados_en_js:
                continue
            faltantes.setdefault(identificador, path.name)

    assert not faltantes, (
        "Ids que el frontend usa pero no publica: "
        + ", ".join(f"{clave} (usado en {valor})" for clave, valor in sorted(faltantes.items()))
    )


def test_el_inspector_no_borra_la_cabecera_estatica():
    """El inspector rellena la cabecera del HTML: no puede vaciar el cuerpo."""
    inspector = js_text("inspector.js")
    assert "this.body.textContent = \"\";" not in inspector, (
        "El inspector borra su propio cuerpo y con el la cabecera del HTML"
    )
    for identificador in ("inspector-icon", "inspector-title", "inspector-sub", "inspector-tabs", "tab-panel"):
        assert identificador in inspector, f"El inspector no usa #{identificador}"


def test_el_boton_de_reabrir_no_esta_dentro_del_panel_derecho():
    """Si vive dentro del panel que se colapsa a 0 px, queda recortado e inusable."""
    html = html_text()
    aside = re.search(r"<aside[^>]*id=\"inspector\"[^>]*>(.*?)</aside>", html, re.S)
    assert aside is not None, "No se encuentra el panel derecho"
    assert "id=\"reopen-inspector\"" not in aside.group(1), (
        "El boton de reabrir debe vivir fuera del panel derecho: con el panel colapsado se recorta"
    )
    assert "id=\"reopen-inspector\"" in html


def test_el_buscador_usa_debounce():
    """Sin debounce, cada pulsacion recorre todo el grafo."""
    main = js_text("main.js")
    assert "SEARCH_DEBOUNCE_MS" in main
    assert "setTimeout" in main, "El buscador debe aplicar el filtro con retardo"


def test_las_tarjetas_de_alerta_son_operables_por_teclado():
    alerts = js_text("alerts.js")
    assert 'setAttribute("role", "button")' in alerts
    assert 'setAttribute("tabindex", "0")' in alerts
    assert "keydown" in alerts


def test_el_copiloto_declara_aria_live():
    """Las respuestas del copiloto deben anunciarse a los lectores de pantalla."""
    assert 'aria-live="polite"' in html_text()


def test_el_copiloto_publica_su_boton_de_cierre():
    """El copiloto vive en la columna derecha: necesita su propio cierre."""
    assert 'id="copilot-close"' in html_text()
    assert 'id="copilot-panel"' in html_text()


def test_la_csp_autoriza_la_hoja_de_estilos_de_cytoscape():
    from backend.api.main import CSP

    assert "unsafe-inline" not in CSP
    assert "unsafe-eval" not in CSP
    assert "sha256-pgvDUBa4IjFA2yuSJ2cqcyxmNYJMborsd0ORcRv9vw8=" in CSP


def test_el_modulo_de_iconos_define_todos_los_roles():
    text = js_text("icons.js")
    for role in ("firewall", "router", "branch_router", "core_switch",
                 "distribution_switch", "access_switch", "server", "host", "cloud"):
        assert role in text, f"Falta el icono del rol {role}"


def test_los_iconos_se_compilan_en_base64():
    text = js_text("icons.js")
    assert "data:image/svg+xml;base64," in text
    assert "btoa" in text


def test_el_data_uri_se_compila_en_base64_y_no_urlencode():
    """Un Data URI con espacios rompe: debe ir en base64, no urlencoded."""
    text = js_text("icons.js")
    assert "data:image/svg+xml;base64," in text
    assert "encodeURIComponent" not in text
    assert "btoa" in text


def test_el_frontend_no_usa_estilos_inline_por_setattribute():
    """La CSP no permite 'unsafe-inline': los anchos se escriben por CSSOM."""
    for path in js_files():
        text = path.read_text(encoding="utf-8")
        assert 'setAttribute("style"' not in text, f"{path.name} escribe style attribute"


@pytest.mark.skipif(find_browser() is None, reason="No hay Chrome ni Edge en esta maquina")
def test_el_frontend_arranca_en_un_navegador_real():
    """Regresion de arranque: el DOM debe coincidir con lo que devuelve la API.

    Un modulo ES que lanza al evaluarse aborta todo main.js: sin este test el
    fallo solo aparece al abrir el navegador.
    """
    script = PROJECT_ROOT / "scripts" / "verify_frontend.py"
    resultado = subprocess.run(
        [sys.executable, str(script)],
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert resultado.returncode == 0, (
        "El frontend no arranco en el navegador:\n"
        + resultado.stdout
        + "\n"
        + resultado.stderr
    )


@pytest.mark.skipif(find_browser() is None, reason="No hay Chrome ni Edge en esta maquina")
def test_las_interacciones_del_frontend_responden():
    """Cableado real: rail, copiloto, panel derecho, barra del mapa, buscador y re-escaneo."""
    script = PROJECT_ROOT / "scripts" / "verify_interactions.py"
    resultado = subprocess.run(
        [sys.executable, str(script)],
        capture_output=True,
        text=True,
        timeout=420,
    )
    assert resultado.returncode == 0, (
        "Las interacciones del frontend no respondieron:\n"
        + resultado.stdout
        + "\n"
        + resultado.stderr
    )


def test_el_panel_de_diagnosticos_expone_los_atributos_de_verificacion():
    html = html_text()
    for atributo in ("data-nodes", "data-links", "data-alerts", "data-errors", "data-ready"):
        assert atributo in html, f"Falta {atributo} en el panel de diagnostico"
    for atributo in ("data-icons", "data-left-state", "data-right-state", "data-map-state"):
        assert atributo in html, f"Falta {atributo} en el panel de diagnostico"
    assert 'id="inspector"' in html
    assert "data-inspector-open" in html
