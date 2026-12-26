"""Orquestador de la auditoria NetSec.

Ejecuta los cinco analizadores independientes, asigna identificadores estables a cada
hallazgo, agrega las alertas de CVE y entrega los hallazgos al registro de eventos
de seguridad.

Cada analizador corre protegido: si uno falla, se registra el fallo, se sigue con
los demas y la auditoria devuelve el detalle de los analizadores que fallaron para
que el scanner lo persista en el snapshot.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone

from ..core.events import emit_error, emit_security_alert
from ..core.logging import get_logger
from ..models.schemas import (
    CVEAlert,
    Device,
    DeviceSnapshot,
    Finding,
    FindingCategory,
    FirewallPolicy,
    Interface,
    Link,
    Neighbor,
    Severity,
)
from .analyzers import cli_hardening, cve_update, firewall_policy, incompatibility, loops
from .auditor_context import AuditContext
from .cve_checker import CveChecker
from .remediation import remediation_for
from .topology_builder import resolve_neighbor_edges

LOGGER = get_logger(__name__)

# Severidades que llegan al colector de eventos. Los LOW se quedan en la API.
ALERT_SEVERITIES = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM)

# Regla -> (identificador estable, categoria, severidad por defecto)
RULES: dict[str, tuple[str, FindingCategory, Severity]] = {
    "link.native_vlan_mismatch": ("F-01", FindingCategory.INCOMPATIBILITY, Severity.HIGH),
    "link.allowed_vlan_mismatch": ("F-02", FindingCategory.INCOMPATIBILITY, Severity.MEDIUM),
    "link.mtu_mismatch": ("F-03", FindingCategory.INCOMPATIBILITY, Severity.MEDIUM),
    "link.speed_duplex_mismatch": ("F-04", FindingCategory.INCOMPATIBILITY, Severity.MEDIUM),
    "link.asymmetric_discovery": ("F-05", FindingCategory.INCOMPATIBILITY, Severity.LOW),
    "link.ospf_mismatch": ("F-06", FindingCategory.INCOMPATIBILITY, Severity.HIGH),
    "link.subnet_mismatch": ("F-07", FindingCategory.INCOMPATIBILITY, Severity.HIGH),
    "stp.mode_conflict": ("F-08", FindingCategory.LOOP, Severity.CRITICAL),
    "stp.access_switch_is_root": ("F-09", FindingCategory.LOOP, Severity.HIGH),
    "stp.access_port_without_protection": ("F-10", FindingCategory.LOOP, Severity.MEDIUM),
    "l2.cycle_without_blocked_port": ("F-11", FindingCategory.LOOP, Severity.HIGH),
    "cli.telnet_enabled": ("F-12", FindingCategory.CLI_HARDENING, Severity.HIGH),
    "cli.snmp_weak_community": ("F-13", FindingCategory.CLI_HARDENING, Severity.HIGH),
    "cli.management_exposed_on_wan": ("F-14", FindingCategory.CLI_HARDENING, Severity.CRITICAL),
    "cli.open_dns_resolver": ("F-15", FindingCategory.CLI_HARDENING, Severity.MEDIUM),
    "fw.any_any_policy": ("F-16", FindingCategory.FIREWALL_POLICY, Severity.CRITICAL),
    "fw.admin_exposed_on_wan": ("F-17", FindingCategory.FIREWALL_POLICY, Severity.HIGH),
    "cve.vulnerable_or_outdated": ("F-18", FindingCategory.CVE_UPDATE, Severity.HIGH),
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def finding_identifier(
    rule: str,
    link_id: str | None,
    devices: list[str],
    title: str,
    base: str,
) -> str:
    """Identificador estable de un hallazgo: se deriva de su contenido, no de su posicion.

    El hash es el de "regla|enlace|equipos|titulo", de modo que el mismo hallazgo
    conserva su ID entre escaneos y anadir otro enlace no mueve los IDs de los
    hallazgos que no han cambiado.
    """
    material = f"{rule}|{link_id or ''}|{','.join(sorted(devices))}|{title}"
    digest = hashlib.sha1(material.encode("utf-8")).hexdigest()[:8]
    return f"{base}-{digest}"


class Auditor:
    """Ejecuta los analizadores y produce hallazgos y alertas de CVE."""

    def __init__(self, cve_checker: CveChecker | None = None) -> None:
        self.cve_checker = cve_checker or CveChecker()
        # Detalle de los analizadores que fallaron en la ultima auditoria.
        self.last_failures: list[dict] = []

    # ------------------------------------------------------------------
    def build_context(self, snapshots: list[DeviceSnapshot]) -> AuditContext:
        """Normaliza los snapshots en el contexto que usan los analizadores."""
        devices: dict[str, Device] = {}
        interfaces: dict[str, list[Interface]] = {}
        neighbors: dict[str, list[Neighbor]] = {}
        policies: dict[str, list[FirewallPolicy]] = {}
        configs: dict[str, str] = {}
        for snapshot in snapshots:
            devices[snapshot.device.id] = snapshot.device
            interfaces[snapshot.device.id] = snapshot.interfaces
            neighbors[snapshot.device.id] = snapshot.neighbors
            policies[snapshot.device.id] = snapshot.firewall_policies
            configs[snapshot.device.id] = snapshot.device.raw_config
        return AuditContext(
            devices=devices,
            interfaces=interfaces,
            neighbors=neighbors,
            policies=policies,
            configs=configs,
            directed_edges=resolve_neighbor_edges(devices, neighbors),
        )

    def audit(
        self, ctx: AuditContext, links: list[Link]
    ) -> tuple[list[Finding], list[CVEAlert], list[dict]]:
        """Ejecuta los cinco analizadores sobre el contexto y la topologia.

        Devuelve (hallazgos, alertas de CVE, analizadores fallidos). Cada
        analizador va protegido: un fallo suyo no impide el resto y queda
        registrado en la tercera posicion para que el scanner lo persista.
        """
        ctx.links = links
        detections: list[dict] = []
        alerts: list[CVEAlert] = []
        failures: list[dict] = []

        for nombre, ejecutar in (
            ("incompatibility", lambda: incompatibility.analyze(ctx)),
            ("loops", lambda: loops.analyze(ctx)),
            ("cli_hardening", lambda: cli_hardening.analyze(ctx)),
            ("firewall_policy", lambda: firewall_policy.analyze(ctx)),
        ):
            try:
                detections.extend(ejecutar() or [])
            except Exception as exc:  # un analizador roto no tumba la auditoria
                failures.append(self._registrar_fallo(nombre, exc))

        try:
            cve_detections, cve_alerts = cve_update.analyze(ctx, self.cve_checker)
            detections.extend(cve_detections or [])
            alerts.extend(cve_alerts or [])
        except Exception as exc:  # pragma: no cover - depende del verificador
            failures.append(self._registrar_fallo("cve_update", exc))

        findings = self._build_findings(ctx, detections)
        self._emitir_alertas(findings)
        self.last_failures = failures
        return findings, alerts, failures

    # ------------------------------------------------------------------
    def _registrar_fallo(self, nombre: str, exc: Exception) -> dict:
        """Registra el fallo de un analizador: log, evento de error y detalle."""
        motivo = str(exc) or exc.__class__.__name__
        LOGGER.warning("El analizador %s fallo: %s", nombre, motivo)
        detalle = {"rule": nombre, "error": motivo, "kind": "analyzer"}
        try:
            emit_error(
                f"El analizador {nombre} fallo: {motivo}",
                action="audit.analyzer_failed",
                **detalle,
            )
        except Exception:  # pragma: no cover - el bus de eventos no debe tumbar nada
            LOGGER.warning("No se pudo registrar el fallo del analizador %s", nombre)
        return detalle

    def _build_findings(self, ctx: AuditContext, detections: list[dict]) -> list[Finding]:
        usados: dict[str, int] = {}
        findings: list[Finding] = []
        ordered = sorted(
            detections,
            key=lambda item: (
                item.get("rule", ""),
                item.get("link_id") or "",
                item.get("title", ""),
            ),
        )
        for item in ordered:
            rule = item.get("rule", "generic")
            if rule in RULES:
                base, category, severity = RULES[rule]
            else:
                base = "X"
                category = FindingCategory.INCOMPATIBILITY
                severity = Severity.LOW
            if item.get("severity"):
                severity = Severity(item["severity"])
            devices = item.get("devices", [])
            title = item.get("title", "")
            finding_id = finding_identifier(
                rule, item.get("link_id"), devices, title, base
            )
            # Dos hallazgos con el mismo contenido comparten ID: se numeran para
            # que ninguno se pise al persistir.
            contador = usados.get(finding_id, 0) + 1
            usados[finding_id] = contador
            if contador > 1:
                finding_id = f"{finding_id}-{contador}"
            vendor = ""
            if devices:
                device = ctx.devices.get(devices[0])
                vendor = device.vendor.value if device else ""
            findings.append(
                Finding(
                    id=finding_id,
                    category=category,
                    severity=severity,
                    title=title,
                    description=item.get("description", ""),
                    devices=devices,
                    link_id=item.get("link_id"),
                    evidence_cli=item.get("evidence", []),
                    remediation=remediation_for(rule, vendor, item.get("context")),
                    reference=item.get("reference", ""),
                    detected_at=_now(),
                )
            )
        return findings

    def _emitir_alertas(self, findings: list[Finding]) -> None:
        """Entrega al colector los hallazgos de severidad CRITICAL, HIGH y MEDIUM."""
        for finding in findings:
            if finding.severity not in ALERT_SEVERITIES:
                continue
            try:
                emit_security_alert(finding)
            except Exception:  # pragma: no cover - el colector no debe tumbar la auditoria
                LOGGER.warning("No se pudo entregar la alerta del hallazgo %s", finding.id)
