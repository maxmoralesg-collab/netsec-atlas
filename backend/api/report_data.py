"""Datos del informe: como se leen del historico y que forma tienen.

Este modulo no genera HTML ni responde a peticiones: solo normaliza lo que
hay en la base de datos (snapshots, equipos, hallazgos y avisos de CVE) para
que el generador del informe y el calculo de tendencia trabajen sobre la misma
estructura.
"""

from __future__ import annotations

import html
import json
import re

# Orden de las severidades: de mayor a menor.
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

# Etiquetas legibles de las categorias del motor.
CATEGORY_LABELS = {
    "incompatibility": "Incompatibilidad",
    "loop": "Bucle",
    "cli_hardening": "Endurecimiento CLI",
    "firewall_policy": "Política de firewall",
    "cve_update": "CVE y actualizaciones",
}

# El informe no puede llevar referencias externas: se sustituyen por texto.
URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)


# --------------------------------------------------------------------- utiles
def _esc(value: object) -> str:
    """Escapa un valor dinamico para insertarlo en el HTML."""
    return html.escape("" if value is None else str(value), quote=True)


def _texto(value: object) -> str:
    """Texto limpio: sin URLs externas y sin espacios sobrantes."""
    limpio = URL_RE.sub("(referencia externa omitida)", "" if value is None else str(value))
    return limpio.strip()


def _severity_rank(value: object) -> int:
    """Posicion de una severidad en el orden de mayor a menor."""
    return SEVERITY_ORDER.get(str(value or "").upper(), 9)


def _vlans(value: object) -> list[int]:
    """Normaliza la lista de VLANs admitidas a enteros ordenados."""
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        partes = [str(item) for item in value]
    else:
        partes = str(value).split(",")
    salida = []
    for parte in partes:
        parte = parte.strip()
        if not parte:
            continue
        try:
            salida.append(int(parte))
        except ValueError:
            continue
    return sorted(salida)


def _parse_finding(row: dict) -> dict:
    """Normaliza una fila de ``findings`` a la forma que usa el informe."""
    try:
        evidencia = json.loads(row.get("evidence") or "[]")
    except (TypeError, ValueError):
        evidencia = []
    if not isinstance(evidencia, list):
        evidencia = []
    equipos = [p.strip() for p in str(row.get("devices") or "").split(",") if p.strip()]
    return {
        "id": row.get("finding_id") or "",
        "severity": str(row.get("severity") or "").upper(),
        "category": row.get("category") or "",
        "title": row.get("title") or "",
        "description": row.get("description") or "",
        "devices": equipos,
        "link_id": row.get("link_id") or "",
        "evidence": [str(linea) for linea in evidencia],
        "remediation": row.get("remediation") or "",
        "reference": row.get("reference") or "",
        "detected_at": row.get("detected_at") or "",
    }


def _device_brief(row: dict) -> dict:
    """Resumen de un equipo."""
    return {
        "device_id": row.get("device_id") or "",
        "hostname": row.get("hostname") or "",
        "vendor": row.get("vendor") or "",
        "model": row.get("model") or "",
        "os_name": row.get("os_name") or "",
        "os_version": row.get("os_version") or "",
        "role": row.get("role") or "",
        "mgmt_ip": row.get("mgmt_ip") or "",
        "site": row.get("site") or "",
        "serial": row.get("serial") or "",
        "status": row.get("status") or "",
        "error_kind": row.get("error_kind") or "",
        # Servicios declarados en el inventario e infraestructura del equipo.
        "services": list(row.get("services") or []),
        "infrastructure": dict(row.get("infrastructure") or {}),
    }


def _link_brief(fila: dict) -> dict:
    """Resumen de un enlace."""
    return {
        "link_id": fila.get("link_id") or "",
        "a_device_id": fila.get("a_device_id") or "",
        "a_interface": fila.get("a_interface") or "",
        "b_device_id": fila.get("b_device_id") or "",
        "b_interface": fila.get("b_interface") or "",
        "layer": fila.get("layer") or "",
        "discovery_protocol": fila.get("discovery_protocol") or "",
    }


def _snapshot_brief(row: dict) -> dict:
    """Resumen de un snapshot con su fecha, para el listado de la tendencia."""
    return {
        "id": int(row.get("id") or 0),
        "mode": row.get("mode") or "",
        "status": row.get("status") or "",
        "started_at": row.get("started_at") or "",
        "finished_at": row.get("finished_at") or "",
        "device_count": int(row.get("device_count") or 0),
        "link_count": int(row.get("link_count") or 0),
        "finding_count": int(row.get("finding_count") or 0),
    }


def _count_by(rows: list[dict], campo: str) -> dict[str, int]:
    """Cuenta elementos de una lista por un campo."""
    conteo: dict[str, int] = {}
    for fila in rows:
        clave = str(fila.get(campo) or "").upper()
        conteo[clave] = conteo.get(clave, 0) + 1
    return conteo


# ------------------------------------------------------------------ collecting
def collect_report(storage, snapshot_id: int) -> dict:
    """Reune los datos del informe a partir de un snapshot guardado.

    Lanza ``LookupError`` si el snapshot no existe: el error se traduce a un
    404 en la API y a un mensaje claro en el script de exportacion.
    """
    resumen = storage.snapshot_summary(snapshot_id)
    if resumen is None:
        raise LookupError(f"Snapshot inexistente: {snapshot_id}")

    dispositivos = storage.get_devices(snapshot_id)
    hallazgos = [_parse_finding(fila) for fila in storage.get_findings(snapshot_id)]
    alertas = storage.get_cve_alerts(snapshot_id)
    enlaces = storage.get_links(snapshot_id)
    interfaces = storage.get_interfaces(snapshot_id)

    por_equipo: dict[str, list[dict]] = {}
    for hallazgo in hallazgos:
        for equipo in hallazgo["devices"]:
            por_equipo.setdefault(equipo, []).append(hallazgo)

    # Un hallazgo con varios equipos se asigna a uno solo (el primero, o el
    # extremo "a" del enlace) para no duplicarlo en el informe.
    duenios: dict[str, str] = {}
    enlaces_por_id = {e.get("link_id"): e for e in enlaces}
    for hallazgo in hallazgos:
        duenio = hallazgo["devices"][0] if hallazgo["devices"] else ""
        if hallazgo["link_id"] and hallazgo["link_id"] in enlaces_por_id:
            extremo = enlaces_por_id[hallazgo["link_id"]].get("a_device_id") or ""
            if extremo in hallazgo["devices"]:
                duenio = extremo
        duenios[hallazgo["id"]] = duenio

    equipos = []
    for fila in dispositivos:
        equipo = _device_brief(fila)
        equipo["findings"] = sorted(
            por_equipo.get(equipo["device_id"], []),
            key=lambda h: (_severity_rank(h["severity"]), h["id"]),
        )
        equipo["interfaces"] = len(
            [i for i in interfaces if i.get("device_id") == equipo["device_id"]]
        )
        equipo["links"] = len(
            [
                e
                for e in enlaces
                if equipo["device_id"] in (e.get("a_device_id"), e.get("b_device_id"))
            ]
        )
        equipo["cve_alerts"] = len(
            [
                a
                for a in alertas
                if equipo["device_id"] in str(a.get("device_id") or "").split(",")
            ]
        )
        equipos.append(equipo)

    equipos.sort(
        key=lambda e: (
            _severity_rank(e["findings"][0]["severity"]) if e["findings"] else 9,
            -len(e["findings"]),
            e["device_id"],
        )
    )

    por_severidad: dict[str, int] = {}
    por_categoria: dict[str, int] = {}
    for hallazgo in hallazgos:
        por_severidad[hallazgo["severity"]] = por_severidad.get(hallazgo["severity"], 0) + 1
        por_categoria[hallazgo["category"]] = por_categoria.get(hallazgo["category"], 0) + 1

    return {
        "snapshot": _snapshot_brief(resumen),
        "devices": equipos,
        "findings": hallazgos,
        "finding_owner": duenios,
        "cve_alerts": alertas,
        "links": enlaces,
        "summary": {
            "devices": len(equipos),
            "links": len(enlaces),
            "findings": len(hallazgos),
            "by_severity": por_severidad,
            "by_category": por_categoria,
            "cve_alerts": len(alertas),
            "cve_by_severity": _count_by(alertas, "severity"),
        },
    }
