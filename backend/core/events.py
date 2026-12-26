"""Registro de eventos de seguridad para el despliegue en servidor.

Tres familias de eventos, pensadas para que un servidor con acceso a la red
pueda entregar su actividad a un SOC:

- **session**: acciones del operador (escaneo lanzado, consulta al copiloto).
- **error**: fallos con su identificador de correlacion, sin trazas internas.
- **security**: alertas de ciberseguridad (hallazgos) con severidad, equipos
  afectados y remediacion.

Cada evento se guarda como una linea JSON en NETSEC_EVENT_LOG (con rotacion por
tamano) y, si se configura, se envia a un colector: syslog (UDP, RFC 5424) o un
webhook SIEM (HTTP POST con token). Un fallo del colector nunca interrumpe la
operacion: se registra y se sigue.
"""

from __future__ import annotations

import json
import os
import socket
import threading
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import get_settings
from .logging import get_logger

LOGGER = get_logger(__name__)

EVENT_KINDS = ("session", "error", "security")
MAX_EVENTS_MEMORY = 500
MAX_DETAIL_LENGTH = 400


class EventBus:
    """Bus de eventos: fichero JSONL en memoria y colectores opcionales."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._recent: deque[dict[str, Any]] = deque(maxlen=MAX_EVENTS_MEMORY)
        self._counters: dict[str, int] = {kind: 0 for kind in EVENT_KINDS}
        self._warned: set[str] = set()

    # ------------------------------------------------------------------
    def emit(self, kind: str, action: str, **fields: Any) -> dict[str, Any]:
        """Construye, registra y entrega un evento."""
        if kind not in EVENT_KINDS:
            kind = "session"
        record: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "kind": kind,
            "action": action,
            "host": socket.gethostname(),
            "app": "netsec-atlas",
        }
        for clave, valor in fields.items():
            if valor is None:
                continue
            record[clave] = _recortar(clave, valor)
        with self._lock:
            self._recent.append(record)
            self._counters[kind] = self._counters.get(kind, 0) + 1
        self._to_file(record)
        self._to_syslog(record)
        self._to_siem(record)
        return record

    # ------------------------------------------------------------------
    def _to_file(self, record: dict[str, Any]) -> None:
        try:
            settings = get_settings()
            ruta = Path(settings.event_log)
            ruta.parent.mkdir(parents=True, exist_ok=True)
            if ruta.exists() and ruta.stat().st_size > settings.event_log_max_mb * 1024 * 1024:
                anterior = ruta.with_suffix(ruta.suffix + ".1")
                if anterior.exists():
                    anterior.unlink()
                ruta.replace(anterior)
            with ruta.open("a", encoding="utf-8") as archivo:
                archivo.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
        except OSError as exc:
            self._avisar("fichero", exc)

    def _to_syslog(self, record: dict[str, Any]) -> None:
        settings = get_settings()
        if not settings.syslog_host:
            return
        try:
            severidad = {"security": "warning", "error": "err", "session": "info"}.get(
                record.get("kind", ""), "info"
            )
            mensaje = (
                f"<134>1 {record['ts']} {record['host']} netsec-atlas - - - "
                f"[netsec@32473 kind=\"{record.get('kind')}\" severity=\"{severidad}\"] "
                + json.dumps(record, ensure_ascii=False, default=str)
            )
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(2.0)
                s.sendto(mensaje.encode("utf-8"), (settings.syslog_host, settings.syslog_port))
        except OSError as exc:
            self._avisar("syslog", exc)

    def _to_siem(self, record: dict[str, Any]) -> None:
        settings = get_settings()
        if not settings.siem_url:
            return
        try:
            import httpx

            cabeceras = {"Content-Type": "application/json"}
            if settings.siem_token:
                cabeceras["Authorization"] = f"Bearer {settings.siem_token}"
            with httpx.Client(timeout=5.0) as cliente:
                cliente.post(settings.siem_url, json=record, headers=cabeceras)
        except Exception as exc:  # pragma: no cover - depende del colector
            self._avisar("siem", exc)

    def _avisar(self, destino: str, exc: Exception) -> None:
        """Avisa una sola vez por destino: un colector caido no puede inundar el log."""
        if destino in self._warned:
            return
        self._warned.add(destino)
        LOGGER.warning("El colector de eventos %s fallo: %s", destino, exc)

    # ------------------------------------------------------------------
    def recent(self, kind: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._recent)
        if kind:
            items = [item for item in items if item.get("kind") == kind]
        if limit < 1:
            return []
        return items[-limit:][::-1]

    def counters(self) -> dict[str, int]:
        with self._lock:
            return dict(self._counters)


def _recortar(clave: str, valor: Any) -> Any:
    """Acorta los textos largos y evita arrastrar secretos a los eventos."""
    if isinstance(valor, str):
        if any(marca in clave.lower() for marca in ("pass", "secret", "token", "key")):
            return "***REDACTED***"
        if len(valor) > MAX_DETAIL_LENGTH:
            return valor[:MAX_DETAIL_LENGTH] + "..."
        return valor
    if isinstance(valor, (int, float, bool)) or valor is None:
        return valor
    if isinstance(valor, (list, tuple)):
        return [_recortar(clave, item) for item in valor][:20]
    if isinstance(valor, dict):
        return {k: _recortar(k, v) for k, v in list(valor.items())[:20]}
    return str(valor)[:MAX_DETAIL_LENGTH]


_BUS = EventBus()


def emit_event(kind: str, action: str, **fields: Any) -> dict[str, Any]:
    """Registra un evento de cualquier familia."""
    return _BUS.emit(kind, action, **fields)


def emit_session(action: str, **fields: Any) -> dict[str, Any]:
    """Registra una accion del operador."""
    return _BUS.emit("session", action, **fields)


def emit_error(message: str, *, action: str = "", **fields: Any) -> dict[str, Any]:
    """Registra un fallo con su correlacion, sin trazas internas."""
    return _BUS.emit(
        "error",
        action or "error",
        detail=message,
        severity="ERROR",
        **fields,
    )


def emit_security_alert(finding: Any, **fields: Any) -> dict[str, Any]:
    """Registra una alerta de ciberseguridad a partir de un hallazgo."""
    datos = {
        "finding_id": getattr(finding, "id", ""),
        "severity": _texto(getattr(getattr(finding, "severity", None), "value", "")),
        "category": _texto(getattr(getattr(finding, "category", None), "value", "")),
        "title": getattr(finding, "title", ""),
        "devices": list(getattr(finding, "devices", []) or []),
        "link_id": getattr(finding, "link_id", None),
        "remediation": getattr(finding, "remediation", ""),
        "reference": getattr(finding, "reference", ""),
    }
    datos.update(fields)
    return _BUS.emit("security", "alert.raised", **datos)


def _texto(valor: Any) -> str:
    if valor is None:
        return ""
    return str(getattr(valor, "value", valor))


def recent_events(kind: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
    """Ultimos eventos registrados (para el operador y el endpoint de la API)."""
    return _BUS.recent(kind, limit)


def event_counters() -> dict[str, int]:
    """Contadores por familia de evento."""
    return _BUS.counters()
