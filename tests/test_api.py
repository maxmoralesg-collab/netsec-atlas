"""Pruebas de la API REST."""

from __future__ import annotations


def test_health(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["counts"]["nodes"] == 9
    assert body["counts"]["links"] == 10


def test_topology_completa(client):
    response = client.get("/api/topology")
    assert response.status_code == 200
    body = response.json()
    assert len(body["nodes"]) == 9
    assert len(body["edges"]) == 10
    assert body["findings"]
    assert body["cve_alerts"]
    assert body["stats"]["nodes"] == 9


def test_listado_de_dispositivos(client):
    response = client.get("/api/devices")
    assert response.status_code == 200
    body = response.json()
    assert len(body) == 9
    assert any(node["id"] == "CORE-CISCO-01" for node in body)
    assert any(node["id"] == "SRV-APP-LNX01" for node in body)
    assert any(node["id"] == "CLOUD-ISP-PE01" for node in body)


def test_ficha_de_dispositivo(client):
    response = client.get("/api/devices/CORE-CISCO-01")
    assert response.status_code == 200
    body = response.json()
    assert body["device"]["id"] == "CORE-CISCO-01"
    assert body["device"]["os_version"] == "17.6.3"
    assert body["interfaces"]
    assert body["neighbors"]
    assert body["config"]
    assert body["findings"]
    assert body["remediation"]
    assert isinstance(body["evidence_lines"], list)


def test_configuracion_sanitizada_en_la_api(client):
    response = client.get("/api/devices/DIST-HUAWEI-01")
    assert response.status_code == 200
    config = response.json()["config"]
    assert "public" not in config
    assert "***REDACTED***" in config


def test_dispositivo_inexistente_404(client):
    response = client.get("/api/devices/NO-EXISTE")
    assert response.status_code == 404
    assert "NO-EXISTE" in response.json()["detail"]


def test_alertas_sin_filtro(client):
    response = client.get("/api/alerts")
    assert response.status_code == 200
    body = response.json()
    assert body["total"] > 0
    assert body["by_category"]


def test_alertas_por_categoria_son_excluyentes(client):
    hardening = client.get("/api/alerts", params={"category": "cli_hardening"}).json()
    firewall = client.get("/api/alerts", params={"category": "firewall_policy"}).json()
    ids_hardening = {a["id"] for a in hardening["alerts"]}
    ids_firewall = {a["id"] for a in firewall["alerts"]}
    assert ids_hardening
    assert ids_firewall
    assert not (ids_hardening & ids_firewall)


def test_alertas_por_severidad(client):
    body = client.get("/api/alerts", params={"severity": "CRITICAL"}).json()
    assert body["total"] > 0
    assert all(a["severity"] == "CRITICAL" for a in body["alerts"])


def test_alertas_por_dispositivo(client):
    body = client.get("/api/alerts", params={"device_id": "BRANCH-MK-02"}).json()
    assert body["total"] > 0
    assert all("BRANCH-MK-02" in a["devices"] for a in body["alerts"])


def test_severidad_invalida_400(client):
    response = client.get("/api/alerts", params={"severity": "MUY-ALTA"})
    assert response.status_code == 400
    assert "severidad" in response.json()["detail"].lower()


def test_categoria_invalida_400(client):
    response = client.get("/api/alerts", params={"category": "inventada"})
    assert response.status_code == 400
    assert "categoria" in response.json()["detail"].lower()


def test_scan(client):
    response = client.post("/api/scan", json={"mode": "mock_lab", "force": True})
    assert response.status_code == 200
    body = response.json()
    assert body["status"] in {"ok", "partial"}
    assert body["snapshot_id"]
    assert body["stats"]["nodes"] == 9


def test_scan_modo_invalido_400(client):
    response = client.post("/api/scan", json={"mode": "inventado"})
    assert response.status_code == 400


def test_snapshots(client):
    response = client.get("/api/snapshots")
    assert response.status_code == 200
    assert response.json()


def test_drift_mismos_snapshots_400(client):
    snapshots = client.get("/api/snapshots").json()
    snapshot_id = snapshots[0]["id"]
    response = client.get("/api/drift", params={"from_id": snapshot_id, "to_id": snapshot_id})
    assert response.status_code == 400


def test_drift_snapshot_inexistente_404(client):
    snapshots = client.get("/api/snapshots").json()
    snapshot_id = snapshots[0]["id"]
    response = client.get("/api/drift", params={"from_id": snapshot_id, "to_id": 999999})
    assert response.status_code == 404


def test_copiloto_determinista(client):
    response = client.post(
        "/api/copilot/analyze",
        json={"question": "Que riesgos criticos hay en el borde de la red?"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["mode"] in {"deterministic", "llm"}
    assert body["answer"]
    assert isinstance(body["sources"], list)


def test_copiloto_con_dispositivo(client):
    response = client.post(
        "/api/copilot/analyze",
        json={"question": "Como puedo corregir esto?", "device_id": "BRANCH-MK-02"},
    )
    assert response.status_code == 200
    assert response.json()["answer"]


def test_copiloto_pregunta_invalida_422(client):
    response = client.post("/api/copilot/analyze", json={"question": "x"})
    assert response.status_code == 422
    assert "errors" in response.json()


def test_cabeceras_de_seguridad(client):
    response = client.get("/api/health")
    headers = response.headers
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["Referrer-Policy"] == "no-referrer"
    assert "Content-Security-Policy" in headers
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]


def test_csp_sin_unsafe_inline(client):
    response = client.get("/api/health")
    assert "unsafe-inline" not in response.headers["Content-Security-Policy"]
    assert "unsafe-eval" not in response.headers["Content-Security-Policy"]


def test_frontend_servido(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "NetSec Atlas" in response.text
    assert "diagnostics" in response.text


def test_js_y_css_servidos(client):
    assert client.get("/js/main.js").status_code == 200
    assert client.get("/css/styles.css").status_code == 200
    assert client.get("/vendor/cytoscape.min.js").status_code == 200


def test_post_con_origin_ajeno_es_rechazado(client):
    response = client.post(
        "/api/scan",
        json={"mode": "mock_lab", "force": True},
        headers={"Origin": "https://sitio-malicioso.example"},
    )
    assert response.status_code == 403
    assert "origen" in response.json()["detail"].lower()


def test_post_con_el_mismo_origen_es_aceptado(client):
    response = client.post(
        "/api/scan",
        json={"mode": "mock_lab", "force": True},
        headers={"Origin": "http://testserver"},
    )
    assert response.status_code == 200


def test_post_sin_origin_es_aceptado(client):
    response = client.post("/api/scan", json={"mode": "mock_lab", "force": True})
    assert response.status_code == 200


def test_el_403_por_origen_lleva_cabeceras_de_seguridad(client):
    response = client.post(
        "/api/scan",
        json={"mode": "mock_lab"},
        headers={"Origin": "https://sitio-malicioso.example"},
    )
    assert response.status_code == 403
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]


def test_el_entrypoint_expone_la_aplicacion():
    from backend import main as entrypoint
    from backend.api.main import app as api_app

    assert entrypoint.app is api_app


# ---------------------------------------------------------------------------
# Fase 9: superficie de ataque
# ---------------------------------------------------------------------------


def test_post_sin_credencial_es_401(app):
    """Sin sesion de navegador ni token no se puede lanzar un escaneo."""
    from fastapi.testclient import TestClient

    with TestClient(app) as anonimo:
        response = anonimo.post("/api/scan", json={"mode": "mock_lab", "force": True})
        assert response.status_code == 401
        assert "token" in response.json()["detail"].lower()


def test_post_con_token_de_api_es_aceptado(app):
    """El token de API habilita el acceso desde scripts."""
    from fastapi.testclient import TestClient

    with TestClient(app) as cliente:
        response = cliente.post(
            "/api/scan",
            json={"mode": "mock_lab", "force": True},
            headers={"X-NetSec-Token": "token-de-prueba"},
        )
        assert response.status_code == 200


def test_post_con_token_incorrecto_es_401(app):
    from fastapi.testclient import TestClient

    with TestClient(app) as cliente:
        response = cliente.post(
            "/api/scan",
            json={"mode": "mock_lab", "force": True},
            headers={"X-NetSec-Token": "token-incorrecto"},
        )
        assert response.status_code == 401


def test_el_inventario_del_cuerpo_se_rechaza(client):
    """El inventario solo puede venir del servidor, nunca del cuerpo."""
    response = client.post(
        "/api/scan",
        json={"mode": "inventory", "inventory": "C:/atacante/inventario.yaml"},
    )
    assert response.status_code == 422


def test_post_con_sec_fetch_site_cross_site_es_403(client):
    response = client.post(
        "/api/scan",
        json={"mode": "mock_lab", "force": True},
        headers={"Sec-Fetch-Site": "cross-site"},
    )
    assert response.status_code == 403


def test_post_con_sec_fetch_site_same_site_es_403(client):
    """Otro puerto del mismo sitio tambien queda fuera."""
    response = client.post(
        "/api/scan",
        json={"mode": "mock_lab", "force": True},
        headers={"Sec-Fetch-Site": "same-site"},
    )
    assert response.status_code == 403


def test_host_no_permitido_es_400(app):
    """El Host lo elige el cliente: se acota a los nombres locales."""
    from fastapi.testclient import TestClient

    with TestClient(app) as cliente:
        response = cliente.get("/api/health", headers={"Host": "atacante.example"})
        assert response.status_code == 400


def test_el_health_informa_del_modo_de_autenticacion(client):
    body = client.get("/api/health").json()
    assert body["auth"]["token_configured"] is True
    assert body["auth"]["mode"] == "session+token"


def test_la_sesion_del_navegador_habilita_los_post(client):
    """El flujo normal del navegador usa la cookie de sesion."""
    assert "netsec_session" in client.cookies
    response = client.post("/api/scan", json={"mode": "mock_lab", "force": True})
    assert response.status_code == 200


def test_copiloto_con_equipo_inexistente_404(client):
    response = client.post(
        "/api/copilot/analyze",
        json={"question": "que pasa con ese equipo?", "device_id": "NO-EXISTE"},
    )
    assert response.status_code == 404


def test_copiloto_con_hallazgo_inexistente_404(client):
    response = client.post(
        "/api/copilot/analyze",
        json={"question": "que pasa con ese hallazgo?", "finding_id": "NO-EXISTE"},
    )
    assert response.status_code == 404


def test_copiloto_pregunta_larga_422(client):
    """La pregunta se acota para que no se envien payloads enormes al LLM."""
    response = client.post("/api/copilot/analyze", json={"question": "x" * 900})
    assert response.status_code == 422
