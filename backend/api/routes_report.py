"""Informe exportable en HTML y comparativa de tendencia entre snapshots.

El modulo tiene dos piezas:

* ``build_report_html``: genera un informe HTML de un solo fichero, sin CDN ni
  scripts de terceros, con portada, una seccion por equipo (hallazgos con
  evidencia y remediacion) y el apartado de avisos de CVE. Se imprime a PDF con
  el "Guardar como PDF" del navegador.
* ``build_trend``: compara dos snapshots y devuelve el drift enriquecido
  (equipos nuevos y desaparecidos, cambios de configuracion por hash,
  interfaces y enlaces que cambiaron y hallazgos nuevos o resueltos). Reutiliza
  el drift que ya calcula ``Storage.drift``, el mismo que sirve ``/api/drift``.

El informe solo lee el historico guardado: la plataforma nunca escribe en un
equipo y la remediacion que propone es orientativa, la aplica el operador.
"""

from __future__ import annotations

import html
import json
import re
from datetime import UTC, datetime

from fastapi import APIRouter, HTTPException

from .deps import get_state

router = APIRouter(prefix="/api/report", tags=["informes"])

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

# Campos de interfaz que se comparan entre snapshots.
INTERFACE_FIELDS = (
    "mode",
    "native_vlan",
    "allowed_vlans",
    "speed_mbps",
    "duplex",
    "mtu",
    "ip_address",
    "prefix_len",
    "bpdu_guard",
    "loop_protect",
    "stp_mode",
    "stp_priority",
)

# Campos de enlace que se comparan entre snapshots.
LINK_FIELDS = (
    "a_interface",
    "b_interface",
    "layer",
    "discovery_protocol",
    "up",
    "speed_mbps",
    "mtu_a",
    "mtu_b",
    "vlan_native_a",
    "vlan_native_b",
    "subnet_a",
    "subnet_b",
)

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


# -------------------------------------------------------------------- informe
REPORT_CSS = """
:root { color-scheme: light; }
body { margin: 0; background: #f4f6fa; color: #16202e; font-family: "Segoe UI", system-ui, sans-serif; font-size: 11pt; line-height: 1.45; }
.report { max-width: 210mm; margin: 0 auto; padding: 16mm 12mm; }
h1, h2, h3, h4, h5 { margin: 0 0 6px; }
h1 { font-size: 22pt; }
h2 { font-size: 15pt; margin-top: 14px; }
h3 { font-size: 12.5pt; margin-top: 10px; }
h5 { font-size: 9pt; letter-spacing: 0.8px; text-transform: uppercase; color: #55627a; margin: 8px 0 3px; }
p { margin: 0 0 6px; }
table { width: 100%; border-collapse: collapse; margin: 4px 0 10px; font-size: 9.5pt; }
th, td { border: 1px solid #c9d2e0; padding: 4px 6px; text-align: left; vertical-align: top; }
th { background: #eef2f8; }
.cover { border-bottom: 3px solid #1f4e9c; padding-bottom: 12px; margin-bottom: 18px; }
.cover-sub { color: #45536b; font-size: 11pt; }
.cover-meta { display: grid; grid-template-columns: 46mm 1fr; gap: 2px 8px; margin: 12px 0 0; font-size: 10pt; }
.cover-meta dt { color: #55627a; }
.cover-meta dd { margin: 0; }
.index { list-style: none; padding: 0; margin: 6px 0 0; }
.index li { border-bottom: 1px dotted #c9d2e0; padding: 3px 0; }
.sev-CRITICAL { border-left: 5px solid #c62828; }
.sev-HIGH { border-left: 5px solid #ef6c00; }
.sev-MEDIUM { border-left: 5px solid #f9a825; }
.sev-LOW { border-left: 5px solid #2e7d32; }
.device { page-break-inside: auto; margin: 0 0 16px; }
.device header { border-bottom: 2px solid #1f4e9c; margin-bottom: 6px; }
.device-meta { display: grid; grid-template-columns: 34mm 1fr 34mm 1fr; gap: 2px 8px; font-size: 9.5pt; }
.device-meta dt { color: #55627a; }
.device-meta dd { margin: 0; }
.finding { border: 1px solid #c9d2e0; border-left-width: 5px; border-radius: 4px; padding: 8px 10px; margin: 8px 0; page-break-inside: avoid; }
.finding-title { font-weight: 600; }
.finding-meta { color: #55627a; font-size: 9pt; margin-bottom: 4px; }
pre { background: #eef1f6; border: 1px solid #d6dce8; border-radius: 4px; padding: 6px 8px; font-family: Consolas, "Courier New", monospace; font-size: 9pt; white-space: pre-wrap; margin: 0 0 4px; }
.remediation { background: #f2f8f2; border-color: #bcd7bc; }
.notes { background: #fdf7e6; border: 1px solid #e3cf92; border-radius: 4px; padding: 10px 12px; }
footer { margin-top: 18px; border-top: 1px solid #c9d2e0; padding-top: 6px; color: #55627a; font-size: 8.5pt; }
@page { size: A4; margin: 16mm 12mm; }
@media print {
  body { background: #fff; font-size: 10pt; }
  .report { max-width: none; padding: 0; }
  .cover { page-break-after: always; }
  .finding { page-break-inside: avoid; }
  h2, h3 { page-break-after: avoid; }
  tr { page-break-inside: avoid; }
  a { color: inherit; text-decoration: none; }
}
"""


def _cover(data: dict, cliente: str, generado: str) -> list[str]:
    """Portada del informe: cliente, fecha, modo, snapshot y resumen."""
    snapshot = data["snapshot"]
    resumen = data["summary"]
    partes = [
        '<header class="cover">',
        "<h1>Informe de auditoría de red</h1>",
        f'<p class="cover-sub">{_esc(cliente)}</p>',
        '<dl class="cover-meta">',
        f"<dt>Cliente / entorno</dt><dd>{_esc(cliente)}</dd>",
        f"<dt>Fecha del informe</dt><dd>{_esc(generado)}</dd>",
        f"<dt>Fecha del snapshot</dt>"
        f"<dd>{_esc(snapshot.get('finished_at') or snapshot.get('started_at') or '')}</dd>",
        f"<dt>Modo de captura</dt><dd>{_esc(snapshot.get('mode') or '')}</dd>",
        f"<dt>Snapshot</dt><dd>#{snapshot.get('id')} ({_esc(snapshot.get('status') or '')})</dd>",
        f"<dt>Equipos evaluados</dt><dd>{resumen['devices']}</dd>",
        f"<dt>Enlaces evaluados</dt><dd>{resumen['links']}</dd>",
        f"<dt>Hallazgos</dt><dd>{resumen['findings']}</dd>",
        f"<dt>Avisos de CVE</dt><dd>{resumen['cve_alerts']}</dd>",
        "</dl>",
        "<h3>Hallazgos por severidad</h3>",
        "<table><thead><tr><th>Severidad</th><th>Hallazgos</th></tr></thead><tbody>",
    ]
    for severidad in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        partes.append(
            f'<tr><td>{_esc(severidad)}</td><td>{resumen["by_severity"].get(severidad, 0)}</td></tr>'
        )
    partes.append("</tbody></table>")
    partes.append("<h3>Hallazgos por categoría</h3>")
    partes.append(
        "<table><thead><tr><th>Categoría</th><th>Hallazgos</th></tr></thead><tbody>"
    )
    for categoria, cantidad in sorted(
        resumen["by_category"].items(), key=lambda item: (-item[1], item[0])
    ):
        partes.append(
            f"<tr><td>{_esc(CATEGORY_LABELS.get(categoria, categoria))}</td>"
            f"<td>{cantidad}</td></tr>"
        )
    partes.append("</tbody></table>")
    partes.append("</header>")
    return partes


def _finding_block(hallazgo: dict, duenio: str) -> list[str]:
    """Bloque de un hallazgo: severidad, descripcion, evidencia y remediacion."""
    otros = [d for d in hallazgo["devices"] if d != duenio]
    detalles = [
        f'Severidad: {_esc(hallazgo["severity"])}',
        f'Categoría: {_esc(CATEGORY_LABELS.get(hallazgo["category"], hallazgo["category"]))}',
    ]
    if otros:
        detalles.append(f'También afecta a: {_esc(", ".join(otros))}')
    if hallazgo["detected_at"]:
        detalles.append(f'Detectado: {_esc(hallazgo["detected_at"])}')
    partes = [
        f'<article class="finding sev-{_esc(hallazgo["severity"] or "LOW")}">',
        f'<div class="finding-title">{_esc(hallazgo["id"])} · {_esc(hallazgo["title"])}</div>',
        '<div class="finding-meta">' + " · ".join(detalles) + "</div>",
    ]
    if hallazgo["description"]:
        partes.append(f'<p>{_esc(_texto(hallazgo["description"]))}</p>')
    partes.append('<h5 title="EVIDENCIA">Evidencia</h5>')
    if hallazgo["evidence"]:
        partes.append(
            '<pre class="finding-evidence">'
            + _esc("\n".join(_texto(linea) for linea in hallazgo["evidence"]))
            + "</pre>"
        )
    else:
        partes.append("<p>Sin líneas de evidencia registradas para este hallazgo.</p>")
    partes.append('<h5 title="REMEDIACION">Remediación</h5>')
    if hallazgo["remediation"]:
        partes.append(
            '<pre class="remediation">' + _esc(_texto(hallazgo["remediation"])) + "</pre>"
        )
    else:
        partes.append("<p>Sin remediación propuesta por el motor.</p>")
    if hallazgo["reference"]:
        partes.append(
            f'<p class="finding-meta">Referencia: {_esc(_texto(hallazgo["reference"]))}</p>'
        )
    partes.append("</article>")
    return partes


def _device_section(equipo: dict, duenios: dict[str, str]) -> list[str]:
    """Seccion de un equipo: sus datos y los hallazgos que le pertenecen."""
    identificador = _esc(equipo["device_id"])
    partes = [
        f'<section class="device" id="equipo-{identificador}">',
        "<header>",
        f"<h2>{_esc(equipo['device_id'])} · "
        f"{_esc(equipo['hostname'] or equipo['device_id'])}</h2>",
        "</header>",
        '<dl class="device-meta">',
        f"<dt>Fabricante</dt><dd>{_esc(equipo['vendor'] or 'sin dato')}</dd>",
        f"<dt>Modelo</dt><dd>{_esc(equipo['model'] or 'sin dato')}</dd>",
        f"<dt>Rol</dt><dd>{_esc(equipo['role'] or 'sin dato')}</dd>",
        f"<dt>Software</dt><dd>{_esc(equipo['os_name'] or 'sin dato')} "
        f"{_esc(equipo['os_version'])}</dd>",
        f"<dt>IP de gestión</dt><dd>{_esc(equipo['mgmt_ip'] or 'sin dato')}</dd>",
        f"<dt>Sede</dt><dd>{_esc(equipo['site'] or 'sin dato')}</dd>",
        f"<dt>Serie</dt><dd>{_esc(equipo['serial'] or 'sin dato')}</dd>",
        f"<dt>Estado</dt><dd>{_esc(equipo['status'] or 'sin dato')}</dd>",
        "</dl>",
        f"<p>Interfaces: {equipo['interfaces']} · Enlaces: {equipo['links']} · "
        f"Avisos de CVE: {equipo['cve_alerts']} · Hallazgos: {len(equipo['findings'])}</p>",
        "<h3>Hallazgos</h3>",
    ]
    propios = [h for h in equipo["findings"] if duenios.get(h["id"]) == equipo["device_id"]]
    if not propios:
        partes.append("<p>Este equipo no tiene hallazgos asociados en este snapshot.</p>")
    for hallazgo in propios:
        partes.extend(_finding_block(hallazgo, equipo["device_id"]))
    partes.append("</section>")
    return partes


def _cve_section(alertas: list[dict]) -> list[str]:
    """Apartado final con los avisos de CVE del snapshot."""
    partes = [
        '<section class="device" id="avisos-cve">',
        "<h2>Avisos de CVE</h2>",
    ]
    if not alertas:
        partes.append("<p>Este snapshot no registra avisos de CVE.</p>")
    else:
        partes.append(
            "<table><thead><tr><th>CVE</th><th>Severidad</th><th>CVSS</th><th>Equipo</th>"
            "<th>Producto</th><th>Versión afectada</th><th>Versión corregida</th>"
            "<th>Explotación conocida</th><th>Resumen</th></tr></thead><tbody>"
        )
        for alerta in sorted(
            alertas,
            key=lambda a: (_severity_rank(a.get("severity")), str(a.get("cve_id"))),
        ):
            cvss = alerta.get("cvss")
            partes.append(
                "<tr>"
                f"<td>{_esc(alerta.get('cve_id'))}</td>"
                f"<td>{_esc(alerta.get('severity'))}</td>"
                f"<td>{_esc(cvss if cvss is not None else 's/d')}</dd>"
                f"<td>{_esc(alerta.get('device_id'))}</td>"
                f"<td>{_esc(alerta.get('product') or alerta.get('vendor'))}</td>"
                f"<td>{_esc(alerta.get('affected_version') or 'sin dato')}</td>"
                f"<td>{_esc(alerta.get('fixed_version') or 'sin dato')}</td>"
                f"<td>{'si' if alerta.get('known_exploited') else 'no'}</td>"
                f"<td>{_esc(_texto(alerta.get('summary')))}</td>"
                "</tr>"
            )
        partes.append("</tbody></table>")
    partes.append(
        "<p>Las referencias externas (boletines del fabricante y del NVD) se omiten a "
        "propósito: el informe es un fichero autocontenido y no depende de la red.</p>"
    )
    partes.append("</section>")
    return partes


def _notes_section() -> list[str]:
    """Alcance y limites del informe."""
    return [
        '<section class="notes" id="alcance">',
        "<h2>Alcance y límites</h2>",
        "<p><strong>Remediación orientativa:</strong> la propone el motor de análisis y la "
        "aplica el operador, con su ventana de mantenimiento y su procedimiento de cambio. "
        "La remediación nunca se ejecuta automáticamente.</p>",
        "<p><strong>Modo solo lectura:</strong> la plataforma NetSec Atlas nunca escribe en un "
        "equipo. Los comandos de la evidencia son de lectura y los que se proponen como "
        "remediación no se ejecutan: son una guía para aplicarlos manualmente.</p>",
        "<p>Este informe refleja el estado del snapshot indicado en la portada. Un escaneo "
        "posterior puede cambiar los hallazgos: compare snapshots con la vista de "
        "tendencia para ver la evolución.</p>",
        "</section>",
    ]


def build_report_html(
    storage,
    snapshot_id: int,
    client_name: str = "",
    mode: str = "",
    generated_at: str | None = None,
) -> str:
    """Genera el informe HTML autocontenido de un snapshot.

    Devuelve un unico string HTML con el CSS embebido: el fichero se abre en el
    navegador, se entrega al cliente y se imprime a PDF sin dependencias
    externas (sin CDN, sin scripts y sin fuentes remotas).
    """
    data = collect_report(storage, snapshot_id)
    snapshot = data["snapshot"]
    cliente = (
        (client_name or "").strip()
        or f"Entorno {mode or snapshot.get('mode') or 'sin modo'}"
    )
    generado = generated_at or datetime.now(UTC).astimezone().strftime(
        "%Y-%m-%d %H:%M %Z"
    )

    partes = [
        "<!DOCTYPE html>",
        '<html lang="es">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<title>Informe de auditoría de red · snapshot #"
        f"{snapshot.get('id')}</title>",
        f"<style>{REPORT_CSS}</style>",
        "</head>",
        "<body>",
        '<div class="report">',
    ]
    partes.extend(_cover(data, cliente, generado))

    partes.append("<h2>Equipos evaluados</h2>")
    partes.append('<ul class="index">')
    for equipo in data["devices"]:
        partes.append(
            f'<li><a href="#equipo-{_esc(equipo["device_id"])}">{_esc(equipo["device_id"])}'
            f' · {_esc(equipo["hostname"] or equipo["device_id"])}</a>'
            f" · {equipo['vendor'] or 'sin fabricante'} · {len(equipo['findings'])} hallazgos</li>"
        )
    partes.append("</ul>")

    partes.append("<h1>Detalle por equipo</h1>")
    for equipo in data["devices"]:
        partes.extend(_device_section(equipo, data["finding_owner"]))

    partes.extend(_cve_section(data["cve_alerts"]))
    partes.extend(_notes_section())
    partes.append(
        "<footer>Informe generado por NetSec Atlas el "
        f"{_esc(generado)} a partir del snapshot #{snapshot.get('id')} "
        f"({_esc(snapshot.get('mode') or '')}). Documento autocontenido: no requiere "
        "conexión a la red ni a ningún servicio externo.</footer>"
    )
    partes.append("</div>")
    partes.append("</body>")
    partes.append("</html>")
    return "\n".join(partes)


# -------------------------------------------------------------------- tendencia
def _interface_changes(storage, from_id: int, to_id: int) -> list[dict]:
    """Interfaces que aparecieron, desaparecieron o cambiaron entre snapshots."""
    antes = {(f.get("device_id"), f.get("name")): f for f in storage.get_interfaces(from_id)}
    despues = {
        (f.get("device_id"), f.get("name")): f for f in storage.get_interfaces(to_id)
    }
    cambios: list[dict] = []
    for clave in sorted(set(antes) | set(despues), key=lambda c: (str(c[0]), str(c[1]))):
        viejo = antes.get(clave)
        nuevo = despues.get(clave)
        diferencias: dict[str, dict] = {}
        if viejo is None:
            diferencias["existencia"] = {"from": "ausente", "to": "presente"}
        elif nuevo is None:
            diferencias["existencia"] = {"from": "presente", "to": "ausente"}
        else:
            for campo in INTERFACE_FIELDS:
                valor_antes = viejo.get(campo)
                valor_nuevo = nuevo.get(campo)
                if campo == "allowed_vlans":
                    valor_antes = _vlans(valor_antes)
                    valor_nuevo = _vlans(valor_nuevo)
                if valor_antes != valor_nuevo:
                    diferencias[campo] = {"from": valor_antes, "to": valor_nuevo}
        if diferencias:
            cambios.append(
                {"device_id": clave[0], "name": clave[1], "changes": diferencias}
            )
    return cambios


def _link_changes(storage, from_id: int, to_id: int) -> list[dict]:
    """Enlaces que cambiaron de atributos entre snapshots."""
    antes = {f.get("link_id"): f for f in storage.get_links(from_id)}
    despues = {f.get("link_id"): f for f in storage.get_links(to_id)}
    cambios: list[dict] = []
    for link_id in sorted(set(antes) & set(despues), key=lambda v: str(v)):
        diferencias: dict[str, dict] = {}
        for campo in LINK_FIELDS:
            valor_antes = antes[link_id].get(campo)
            valor_nuevo = despues[link_id].get(campo)
            if valor_antes != valor_nuevo:
                diferencias[campo] = {"from": valor_antes, "to": valor_nuevo}
        if diferencias:
            cambios.append({"link_id": link_id, "changes": diferencias})
    return cambios


def _finding_details(rows: list[dict], ids: list[str]) -> list[dict]:
    """Detalle de los hallazgos indicados, con severidad, categoria y titulo."""
    por_id = {fila.get("finding_id"): fila for fila in rows}
    detalle: list[dict[str, object]] = []
    for finding_id in ids:
        fila = por_id.get(finding_id)
        if fila is None:
            detalle.append(
                {"finding_id": finding_id, "severity": "", "category": "", "title": ""}
            )
            continue
        detalle.append(
            {
                "finding_id": finding_id,
                "severity": str(fila.get("severity") or "").upper(),
                "category": fila.get("category") or "",
                "title": fila.get("title") or "",
                "devices": [
                    p.strip()
                    for p in str(fila.get("devices") or "").split(",")
                    if p.strip()
                ],
            }
        )
    return detalle


def build_trend(storage, from_id: int, to_id: int) -> dict:
    """Compara dos snapshots y devuelve la tendencia (drift) enriquecida.

    Reutiliza ``Storage.drift``, el calculo que ya sirve ``GET /api/drift``, y
    lo completa con el detalle de interfaces, enlaces y hallazgos.
    """
    if from_id == to_id:
        raise ValueError("Los snapshots deben ser distintos")
    if storage.snapshot_summary(from_id) is None:
        raise LookupError(f"Snapshot inexistente: {from_id}")
    if storage.snapshot_summary(to_id) is None:
        raise LookupError(f"Snapshot inexistente: {to_id}")

    base = storage.drift(from_id, to_id)
    dispositivos_antes = {f["device_id"]: f for f in storage.get_devices(from_id)}
    dispositivos_despues = {f["device_id"]: f for f in storage.get_devices(to_id)}
    hallazgos_antes = storage.get_findings(from_id)
    hallazgos_despues = storage.get_findings(to_id)
    enlaces_antes = {f.get("link_id"): f for f in storage.get_links(from_id)}
    enlaces_despues = {f.get("link_id"): f for f in storage.get_links(to_id)}

    equipos_nuevos = [
        _device_brief(dispositivos_despues[device_id]) for device_id in base["devices_added"]
    ]
    equipos_fuera = [
        _device_brief(dispositivos_antes[device_id]) for device_id in base["devices_removed"]
    ]
    enlaces_nuevos = [
        _link_brief(enlaces_despues.get(link_id, {})) for link_id in base["links_added"]
    ]
    enlaces_fuera = [
        _link_brief(enlaces_antes.get(link_id, {})) for link_id in base["links_removed"]
    ]

    interfaces = _interface_changes(storage, from_id, to_id)
    enlaces_cambiados = _link_changes(storage, from_id, to_id)
    hallazgos_nuevos = _finding_details(hallazgos_despues, base["findings_new"])
    hallazgos_resueltos = _finding_details(hallazgos_antes, base["findings_resolved"])

    cambios = (
        len(equipos_nuevos)
        + len(equipos_fuera)
        + len(base["config_changes"])
        + len(interfaces)
        + len(enlaces_nuevos)
        + len(enlaces_fuera)
        + len(enlaces_cambiados)
        + len(hallazgos_nuevos)
        + len(hallazgos_resueltos)
    )

    return {
        "from_snapshot": _snapshot_brief(storage.snapshot_summary(from_id)),
        "to_snapshot": _snapshot_brief(storage.snapshot_summary(to_id)),
        "devices_added": equipos_nuevos,
        "devices_removed": equipos_fuera,
        "config_changes": base["config_changes"],
        "interface_changes": interfaces,
        "links_added": enlaces_nuevos,
        "links_removed": enlaces_fuera,
        "links_changed": enlaces_cambiados,
        "findings_new": hallazgos_nuevos,
        "findings_resolved": hallazgos_resueltos,
        "changes": cambios,
    }


# ---------------------------------------------------------------------- rutas
@router.get("/snapshots")
def report_snapshots(limit: int = 20) -> dict:
    """Snapshots disponibles con su fecha, para elegir la comparacion."""
    if limit < 1 or limit > 200:
        raise HTTPException(status_code=400, detail="El limite debe estar entre 1 y 200")
    filas = get_state().storage.list_snapshots(limit)
    return {
        "snapshots": [_snapshot_brief(fila) for fila in filas],
        "total": len(filas),
    }


@router.get("/trend")
def report_trend(from_id: int, to_id: int) -> dict:
    """Tendencia entre dos snapshots: drift enriquecido con el detalle."""
    state = get_state()
    if from_id == to_id:
        raise HTTPException(status_code=400, detail="Los snapshots deben ser distintos")
    for snapshot_id in (from_id, to_id):
        if state.storage.snapshot_summary(snapshot_id) is None:
            raise HTTPException(
                status_code=404, detail=f"Snapshot inexistente: {snapshot_id}"
            )
    try:
        return build_trend(state.storage, from_id, to_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
