"""Generador del informe HTML autocontenido.

Un solo fichero con el CSS embebido: ni un CDN, ni scripts, ni fuentes
remotas. Se abre en el navegador, se entrega al cliente y se imprime a PDF sin
dependencias externas.
"""

from __future__ import annotations

from datetime import UTC, datetime

from .report_data import CATEGORY_LABELS, _esc, _severity_rank, _texto, collect_report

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
        '<p class="cover-sub">NetSec Atlas · auditoría de red en modo solo lectura</p>',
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
    # El nombre del informe es el id; el hostname solo se anade cuando aporta algo.
    hostname = (equipo["hostname"] or "").strip()
    titulo = (
        _esc(equipo["device_id"])
        if not hostname or hostname == equipo["device_id"]
        else f"{_esc(equipo['device_id'])} · {_esc(hostname)}"
    )
    partes = [
        f'<section class="device" id="equipo-{identificador}">',
        "<header>",
        f"<h2>{titulo}</h2>",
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
    ]
    partes.extend(_servicios_block(equipo))
    partes.append("<h3>Hallazgos</h3>")
    propios = [h for h in equipo["findings"] if duenios.get(h["id"]) == equipo["device_id"]]
    if not propios:
        partes.append("<p>Este equipo no tiene hallazgos asociados en este snapshot.</p>")
    for hallazgo in propios:
        partes.extend(_finding_block(hallazgo, equipo["device_id"]))
    partes.append("</section>")
    return partes


def _servicios_block(equipo: dict) -> list[str]:
    """Servicios que declara el inventario e infraestructura que lo sostiene."""
    infra = equipo.get("infrastructure") or {}
    servicios = equipo.get("services") or []
    partes = ["<h3>Servicios e infraestructura</h3>"]
    if infra:
        partes.append(
            "<table><thead><tr><th>Dato</th><th>Valor</th></tr></thead><tbody>"
        )
        for etiqueta, clave in (
            ("Tecnologia que lo hospeda", "platform"),
            ("Detalle de la plataforma", "platform_detail"),
            ("Sistema operativo", "os"),
            ("Version del sistema", "os_detail"),
            ("Hosting", "hosting"),
            ("Ubicacion fisica", "location"),
            ("Proveedor", "provider"),
            ("Notas", "notes"),
        ):
            valor = str(infra.get(clave) or "")
            if not valor:
                continue
            partes.append(f"<tr><td>{_esc(etiqueta)}</td><td>{_esc(valor)}</td></tr>")
        partes.append("</tbody></table>")
    if servicios:
        partes.append(
            "<table><thead><tr><th>Servicio</th><th>Puerto</th><th>Protocolo</th>"
            "<th>Exposicion</th><th>Critico</th><th>Propietario</th>"
            "<th>Descripcion</th></tr></thead><tbody>"
        )
        for servicio in servicios:
            puerto = servicio.get("port")
            partes.append(
                "<tr>"
                f"<td>{_esc(servicio.get('name'))}</td>"
                f"<td>{_esc(puerto if puerto is not None else '-')}</td>"
                f"<td>{_esc(servicio.get('protocol') or '-')}</td>"
                f"<td>{_esc(servicio.get('exposure') or '-')}</td>"
                f"<td>{'si' if servicio.get('critical') else 'no'}</td>"
                f"<td>{_esc(servicio.get('owner') or '-')}</td>"
                f"<td>{_esc(_texto(servicio.get('description')) or '-')}</td>"
                "</tr>"
            )
        partes.append("</tbody></table>")
        partes.append(
            "<p>Los servicios son los declarados en el inventario: NetSec Atlas no "
            "sondea puertos ni procesos.</p>"
        )
    if not servicios and not infra:
        partes.append(
            "<p>El inventario no declara servicios ni infraestructura para este equipo.</p>"
        )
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
    # Fecha con desplazamiento explicito: el nombre largo del huso depende del
    # sistema y no sirve para un documento que se entrega al cliente.
    generado = generated_at or datetime.now(UTC).astimezone().strftime(
        "%Y-%m-%d %H:%M (UTC%z)"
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
