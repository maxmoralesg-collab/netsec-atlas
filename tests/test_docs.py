"""Los tres documentos de Fase 0 existen con las secciones exigidas."""

from __future__ import annotations

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]

REQUIRED_DOCS = {
    "PLAN_DESARROLLO.md": [
        "Fase 0",
        "Fase 1",
        "Fase 2",
        "Fase 3",
        "Fase 4",
        "Fase 5",
        "Fase 6",
        "Criterio",
        "Bitacora",
    ],
    "ARQUITECTURA.md": [
        "Device",
        "Interface",
        "Neighbor",
        "Link",
        "FirewallPolicy",
        "Finding",
        "CVEAlert",
        "TopologyGraph",
        "Contrato de API",
        "Safety harness",
    ],
    "VENDOR_KNOWLEDGE_BASE.md": [
        "Cisco",
        "Fortinet",
        "Huawei",
        "Aruba",
        "MikroTik",
        "PAN-OS",
    ],
}


def test_documentos_existen():
    for name in REQUIRED_DOCS:
        assert (PROJECT_ROOT / name).exists(), f"Falta el documento {name}"


def test_documentos_tienen_secciones():
    for name, sections in REQUIRED_DOCS.items():
        content = (PROJECT_ROOT / name).read_text(encoding="utf-8")
        for section in sections:
            assert section.lower() in content.lower(), f"{name} no menciona {section}"


def test_readme_presente():
    assert (PROJECT_ROOT / "README.md").exists()


def test_env_example_sin_secretos():
    content = (PROJECT_ROOT / ".env.example").read_text(encoding="utf-8")
    assert "LLM_API_KEY=" in content
    for line in content.splitlines():
        if line.startswith("LLM_API_KEY="):
            assert line.strip() == "LLM_API_KEY=", "El ejemplo no debe traer credenciales"


# ---------------------------------------------------------------------------
# Coherencia entre la documentacion y el codigo (Fase 12, T12.8)
# ---------------------------------------------------------------------------

import re

import pytest


@pytest.fixture(scope="module")
def readme() -> str:
    return (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def rutas_de_la_api() -> set[str]:
    """Rutas reales del contrato de API.

    FastAPI 0.168 ya no aplana los routers incluidos en ``app.routes`` (los
    guarda como ``_IncludedRouter``), asi que la fuente fiable es el esquema
    OpenAPI, que ya lleva el prefijo aplicado.
    """
    from backend.api.main import create_app

    app = create_app()
    esquema = app.openapi()
    rutas = {ruta for ruta in esquema.get("paths", {}) if ruta.startswith("/api")}
    # Las paginas de documentacion se sirven fuera del esquema OpenAPI.
    rutas |= {ruta.path for ruta in app.routes if getattr(ruta, "path", "").startswith("/api")}
    return rutas


def test_el_readme_documenta_todas_las_rutas_de_la_api(readme, rutas_de_la_api):
    faltan = sorted(ruta for ruta in rutas_de_la_api if ruta not in readme)
    assert not faltan, f"rutas de la API sin documentar en el README: {faltan}"


def test_el_readme_no_documenta_rutas_inexistentes(readme, rutas_de_la_api):
    documentadas = set(re.findall(r"\| (?:GET|POST) \| (/api/[a-zA-Z0-9_{}/\-\[\]]+)", readme))
    inventadas = sorted(ruta for ruta in documentadas if ruta not in rutas_de_la_api)
    assert not inventadas, f"el README documenta rutas que no existen: {inventadas}"


def test_el_env_example_documenta_las_variables_de_red():
    """Toda variable que lee el codigo aparece en el .env.example."""
    documentadas = set()
    for linea in (PROJECT_ROOT / ".env.example").read_text(encoding="utf-8").splitlines():
        linea = linea.strip()
        if linea.startswith("#") or "=" not in linea:
            continue
        documentadas.add(linea.split("=", 1)[0].strip())

    codigo = (PROJECT_ROOT / "backend" / "core" / "config.py").read_text(encoding="utf-8")
    leidas = set(re.findall(r'_env(?:_bool|_int)?\(\s*"([A-Z0-9_]+)"', codigo))
    leidas |= {"NVD_API_KEY", "LLM_API_KEY", "LLM_BASE_URL", "LLM_MODEL", "LLM_TIMEOUT"}
    leidas |= {"NETSEC_KNOWN_HOSTS"}  # la lee el transporte NETCONF

    faltan = sorted(variable for variable in leidas if variable not in documentadas)
    assert not faltan, f"variables de entorno sin documentar en .env.example: {faltan}"
    assert "NETSEC_API_TOKEN" in documentadas
    assert "NETSEC_EVENT_LOG" in documentadas
    assert "NETSEC_SCAN_CONCURRENCY" in documentadas


def test_los_conteos_del_readme_son_los_reales(readme, graph):
    """Los numeros del README coinciden con lo que devuelve el motor."""
    esperado = re.search(r"arranca con (\d+) alertas \((\d+) criticas\)", readme)
    assert esperado, "el README debe decir cuantos avisos y criticas hay"
    alertas = int(esperado.group(1))
    criticas = int(esperado.group(2))
    assert len(graph.findings) == alertas, (
        f"el README dice {alertas} alertas y el motor devuelve {len(graph.findings)}"
    )
    reales_criticas = len([f for f in graph.findings if f.severity.value == "CRITICAL"])
    assert reales_criticas == criticas, (
        f"el README dice {criticas} criticas y el motor devuelve {reales_criticas}"
    )
    nodos = re.search(r"data-nodes \| (\d+)", readme)
    enlaces = re.search(r"data-links \| (\d+)", readme)
    assert nodos and enlaces, "el README debe documentar los conteos del mapa"
    assert len(graph.nodes) == int(nodos.group(1))
    assert len(graph.edges) == int(enlaces.group(1))


def test_los_atributos_de_diagnostico_documentados_existen(readme):
    html = (PROJECT_ROOT / "frontend" / "index.html").read_text(encoding="utf-8")
    documento = set(re.findall(r"\| #diagnostics \| (data-[a-z-]+) \|", readme))
    assert documento, "el README debe documentar los atributos de diagnostico"
    faltan = sorted(atributo for atributo in documento if atributo not in html)
    assert not faltan, f"atributos documentados que no existen en el HTML: {faltan}"


def test_la_bitacora_recoge_las_fases_entregadas():
    texto = (PROJECT_ROOT / "PLAN_DESARROLLO.md").read_text(encoding="utf-8")
    for fase in range(8, 13):
        assert re.search(rf"\| {fase} \| (completada|en curso)", texto), (
            f"la bitacora no recoge la fase {fase}"
        )


def test_el_readme_explica_el_modo_de_solo_lectura(readme):
    assert "solo lectura" in readme.lower()
    assert "NETSEC_API_TOKEN" in readme
