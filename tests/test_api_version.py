"""Pruebas del versionado de la API (Fase 12, T12.7).

Un cliente puede fijarse al contrato con el prefijo /api/v1 y detectar la
version por la cabecera X-API-Version. Las rutas /api/... siguen funcionando
como alias compatible: no se rompe ningun cliente existente.
"""

from __future__ import annotations

RUTAS_API = (
    "/api/health",
    "/api/topology",
    "/api/devices",
    "/api/alerts",
    "/api/snapshots",
    "/api/events",
)


def test_health_declara_la_version_del_contrato(client):
    """El health dice con que version del contrato se esta hablando."""
    response = client.get("/api/health")
    assert response.status_code == 200
    body = response.json()
    assert body["api_version"] == "1"
    assert body["api_versioned_paths"] == ["/api/v1"]


def test_health_documenta_el_alias_compatible(client):
    """La politica deja claro que /api/... no se rompe."""
    body = client.get("/api/health").json()
    politica = body["api_version_policy"]
    assert politica["version"] == "1"
    assert politica["versioned_prefix"] == "/api/v1"
    assert politica["legacy_prefix"] == "/api"
    assert politica["legacy_status"] == "alias compatible"
    assert politica["header"] == "X-API-Version"


def test_health_versionado_responde_lo_mismo_que_el_legacy(client):
    """/api/v1/health devuelve el mismo cuerpo que /api/health."""
    legacy = client.get("/api/health")
    versionado = client.get("/api/v1/health")
    assert legacy.status_code == 200
    assert versionado.status_code == 200
    cuerpo_legacy = legacy.json()
    cuerpo_versionado = versionado.json()
    for clave in (
        "status",
        "mode",
        "api_version",
        "api_versioned_paths",
        "api_version_policy",
        "counts",
        "critical",
        "auth",
        "tls",
    ):
        assert cuerpo_versionado[clave] == cuerpo_legacy[clave], clave


def test_topologia_versionada_es_el_mismo_grafo(client):
    """El prefijo versionado no cambia el grafo que se sirve."""
    legacy = client.get("/api/topology")
    versionado = client.get("/api/v1/topology")
    assert legacy.status_code == 200
    assert versionado.status_code == 200
    assert versionado.json() == legacy.json()


def test_las_rutas_legacy_siguen_funcionando(client):
    """No hay rotura de clientes: /api/... responde como siempre."""
    for ruta in RUTAS_API:
        respuesta = client.get(ruta)
        assert respuesta.status_code == 200, ruta


def test_las_rutas_versionadas_responden_como_las_legacy(client):
    """Cada ruta versionada responde igual que su equivalente sin version."""
    for ruta in RUTAS_API:
        legacy = client.get(ruta)
        versionado = client.get("/api/v1" + ruta[len("/api") :])
        assert legacy.status_code == 200, ruta
        assert versionado.status_code == legacy.status_code, ruta
        assert versionado.json() == legacy.json(), ruta


def test_drift_versionado_coincide_con_el_legacy(client):
    """El drift tambien responde igual bajo el prefijo versionado."""
    ids = [s["id"] for s in client.get("/api/snapshots").json()]
    origen = ids[0]
    destino = ids[1] if len(ids) > 1 else ids[0] + 1000
    parametros = {"from_id": origen, "to_id": destino}
    legacy = client.get("/api/drift", params=parametros)
    versionado = client.get("/api/v1/drift", params=parametros)
    assert versionado.status_code == legacy.status_code
    assert versionado.json() == legacy.json()


def test_la_cabecera_de_version_aparece_en_la_api(client):
    """Cada respuesta de la API dice con que version se responde."""
    for ruta in ("/api/health", "/api/v1/health", "/api/topology", "/api/v1/topology"):
        respuesta = client.get(ruta)
        assert respuesta.headers["X-API-Version"] == "1", ruta


def test_docs_y_openapi_siguen_disponibles(client):
    """El middleware de versionado no toca la documentacion de la API."""
    docs = client.get("/api/docs")
    assert docs.status_code == 200
    assert "swagger" in docs.text.lower()
    assert client.get("/api/openapi.json").status_code == 200


def test_los_estaticos_del_frontend_siguen_sirviendose(client):
    """El middleware de versionado no toca los ficheros estaticos."""
    assert client.get("/").status_code == 200
    assert client.get("/js/main.js").status_code == 200
    assert client.get("/css/styles.css").status_code == 200
    assert client.get("/vendor/cytoscape.min.js").status_code == 200


def test_la_interfaz_sigue_cargando(client):
    """La interfaz sigue mostrando lo mismo de siempre."""
    respuesta = client.get("/")
    assert respuesta.status_code == 200
    assert "NetSec Atlas" in respuesta.text


def test_el_prefijo_versionado_solo_afecta_a_las_rutas_de_la_api(client):
    """Un /api/v1/... que no existe responde 404, como su equivalente legacy."""
    assert client.get("/api/no-existe").status_code == 404
    assert client.get("/api/v1/no-existe").status_code == 404
