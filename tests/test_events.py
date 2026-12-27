"""Pruebas del bus de eventos de seguridad (despliegue en servidor).

Cubre las tres familias (session, error, security), el registro en fichero
JSONL con rotacion, la redaccion de secretos, la entrega a colectores y el
endpoint `/api/events`.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from backend.core.config import get_settings
from backend.core.events import (
    emit_error,
    emit_event,
    emit_security_alert,
    emit_session,
    event_counters,
    recent_events,
)
from backend.models.schemas import Finding, FindingCategory, Severity


@pytest.fixture(autouse=True)
def _ajustar_registro(tmp_path, monkeypatch):
    """Redirige el registro a un fichero temporal y recarga la configuracion."""
    monkeypatch.setenv("NETSEC_EVENT_LOG", str(tmp_path / "events.jsonl"))
    monkeypatch.setenv("NETSEC_EVENT_LOG_MAX_MB", "20")
    monkeypatch.setenv("NETSEC_SYSLOG_HOST", "")
    monkeypatch.setenv("NETSEC_SIEM_URL", "")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _leer_lineas(ruta: Path) -> list[dict]:
    if not ruta.exists():
        return []
    return [json.loads(linea) for linea in ruta.read_text(encoding="utf-8").splitlines() if linea.strip()]


# ---------------------------------------------------------------- sesion


def test_emit_session_registra_la_accion_del_operador():
    registro = emit_session("scan.requested", mode="mock_lab", auth="session")
    assert registro["kind"] == "session"
    assert registro["action"] == "scan.requested"
    assert registro["mode"] == "mock_lab"
    assert registro["app"] == "netsec-atlas"
    assert registro["ts"].endswith("+00:00")
    assert registro["host"]


def test_emit_session_aparece_en_el_registro_y_en_la_bitacora():
    emit_session("scan.completed", findings=3)
    assert any(item["action"] == "scan.completed" for item in recent_events())
    assert any(item["action"] == "scan.completed" for item in recent_events("session"))


# ---------------------------------------------------------------- errores


def test_emit_error_conserva_el_detalle_sin_traza():
    registro = emit_error("Fallo al consultar la API", action="copilot.query", request_id="abc")
    assert registro["kind"] == "error"
    assert registro["severity"] == "ERROR"
    assert registro["detail"] == "Fallo al consultar la API"
    assert registro["request_id"] == "abc"
    assert "Traceback" not in json.dumps(registro)


# ---------------------------------------------------------------- seguridad


def test_emit_security_alert_traslada_el_hallazgo():
    hallazgo = Finding(
        id="F-01-abcd1234",
        category=FindingCategory.FIREWALL_POLICY,
        severity=Severity.HIGH,
        title="Politica any-any",
        devices=["fw-01"],
        remediation="Restringir el origen",
    )
    registro = emit_security_alert(hallazgo)
    assert registro["kind"] == "security"
    assert registro["action"] == "alert.raised"
    assert registro["finding_id"] == "F-01-abcd1234"
    assert registro["severity"] == "HIGH"
    assert registro["category"] == "firewall_policy"
    assert registro["devices"] == ["fw-01"]
    assert registro["remediation"] == "Restringir el origen"


def test_emit_security_alert_acepta_campos_adicionales():
    hallazgo = Finding(
        id="F-02-0000ffff",
        category=FindingCategory.LOOP,
        severity=Severity.MEDIUM,
        title="Bucle de spanning tree",
    )
    registro = emit_security_alert(hallazgo, scan_id="scan-7", source="auditor")
    assert registro["scan_id"] == "scan-7"
    assert registro["source"] == "auditor"


# ---------------------------------------------------------------- contadores


def test_los_contadores_suman_por_familia():
    antes = event_counters()
    emit_session("scan.requested")
    emit_error("Fallo", action="scan.completed")
    emit_security_alert(
        Finding(id="F-03-1111aaaa", category=FindingCategory.LOOP, severity=Severity.LOW, title="x")
    )
    despues = event_counters()
    assert despues["session"] == antes["session"] + 1
    assert despues["error"] == antes["error"] + 1
    assert despues["security"] == antes["security"] + 1


def test_recent_events_filtra_por_familia_y_limita():
    antes = len(recent_events("session"))
    emit_session("uno")
    emit_session("dos")
    emit_error("tres")
    assert len(recent_events("session")) == antes + 2
    assert len(recent_events("session", limit=1)) == 1
    assert recent_events("session", limit=1)[0]["action"] == "dos"


def test_una_familia_desconocida_cae_en_sesion():
    assert emit_event("inventada", "accion")["kind"] == "session"


# ---------------------------------------------------------------- fichero


def test_los_eventos_se_guardan_en_jsonl(tmp_path):
    emit_session("scan.requested", mode="mock_lab")
    emit_error("Fallo de colector", action="syslog.send")
    lineas = _leer_lineas(tmp_path / "events.jsonl")
    assert len(lineas) == 2
    assert lineas[0]["kind"] == "session"
    assert lineas[1]["kind"] == "error"


def test_el_fichero_rota_cuando_supera_el_tamano_maximo(tmp_path, monkeypatch):
    monkeypatch.setenv("NETSEC_EVENT_LOG_MAX_MB", "0")
    get_settings.cache_clear()
    emit_session("primero")
    emit_session("segundo")
    assert (tmp_path / "events.jsonl.1").exists()
    assert len(_leer_lineas(tmp_path / "events.jsonl")) == 1


def test_un_fichero_no_escribible_no_rompe_la_aplicacion(tmp_path, monkeypatch):
    # Un directorio donde deberia ir el fichero: la escritura falla.
    (tmp_path / "events.jsonl").mkdir()
    registro = emit_session("scan.requested")
    assert registro["kind"] == "session"


# ---------------------------------------------------------------- secretos


def test_los_secretos_se_enmascaran():
    registro = emit_session("scan.requested", api_token="super-secreto", password="clave")
    assert registro["api_token"] == "***REDACTED***"
    assert registro["password"] == "***REDACTED***"


def test_los_textos_largos_se_truncan():
    registro = emit_session("scan.requested", detalle="a" * 900)
    assert len(registro["detalle"]) < 500
    assert registro["detalle"].endswith("...")


def test_los_valores_nulos_no_se_guardan():
    registro = emit_session("scan.requested", modo=None)
    assert "modo" not in registro


# ---------------------------------------------------------------- colectores


def test_un_colector_caido_no_interrumpe_la_aplicacion(monkeypatch):
    monkeypatch.setenv("NETSEC_SIEM_URL", "http://127.0.0.1:9/colector")
    get_settings.cache_clear()
    registro = emit_session("scan.requested", modo="mock_lab")
    assert registro["kind"] == "session"
    assert registro["modo"] == "mock_lab"


def test_el_registro_sobrevive_a_un_colector_caido(tmp_path, monkeypatch):
    monkeypatch.setenv("NETSEC_SIEM_URL", "http://127.0.0.1:9/colector")
    get_settings.cache_clear()
    emit_session("scan.requested")
    assert len(_leer_lineas(tmp_path / "events.jsonl")) == 1


# ---------------------------------------------------------------- API


def test_el_endpoint_de_eventos_devuelve_los_ultimos_eventos(client):
    respuesta = client.get("/api/events?limit=10")
    assert respuesta.status_code == 200
    cuerpo = respuesta.json()
    assert "events" in cuerpo
    assert "counters" in cuerpo
    assert cuerpo["total"] == len(cuerpo["events"])


def test_el_endpoint_de_eventos_filtra_por_familia(client):
    emit_session("scan.requested")
    respuesta = client.get("/api/events?kind=session")
    assert respuesta.status_code == 200
    assert all(item["kind"] == "session" for item in respuesta.json()["events"])


def test_el_endpoint_rechaza_una_familia_invalida(client):
    respuesta = client.get("/api/events?kind=inventada")
    assert respuesta.status_code == 400


def test_el_endpoint_rechaza_un_limite_invalido(client):
    assert client.get("/api/events?limit=0").status_code == 400
    assert client.get("/api/events?limit=5000").status_code == 400


def test_el_endpoint_de_health_informa_de_los_contadores(client):
    respuesta = client.get("/api/health")
    assert respuesta.status_code == 200
    assert "events" in respuesta.json()
