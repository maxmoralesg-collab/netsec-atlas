"""Orquestador de la auditoria NetSec.

Ejecuta los cinco analizadores independientes, asigna identificadores estables a cada
hallazgo y agrega las alertas de CVE.
"""

from __future__ import annotations

from datetime import datetime, timezone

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


class Auditor:
    """Ejecuta los analizadores y produce hallazgos y alertas de CVE."""

    def __init__(self, cve_checker: CveChecker | None = None) -> None:
        self.cve_checker = cve_checker or CveChecker()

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
    ) -> tuple[list[Finding], list[CVEAlert]]:
        """Ejecuta los cinco analizadores sobre el contexto y la topologia."""
        ctx.links = links
        detections: list[dict] = []
        detections.extend(incompatibility.analyze(ctx))
        detections.extend(loops.analyze(ctx))
        detections.extend(cli_hardening.analyze(ctx))
        detections.extend(firewall_policy.analyze(ctx))
        cve_detections, alerts = cve_update.analyze(ctx, self.cve_checker)
        detections.extend(cve_detections)
        return self._build_findings(ctx, detections), alerts

    # ------------------------------------------------------------------
    def _build_findings(self, ctx: AuditContext, detections: list[dict]) -> list[Finding]:
        counters: dict[str, int] = {}
        extras: dict[str, int] = {}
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
                counters[base] = counters.get(base, 0) + 1
                finding_id = base if counters[base] == 1 else f"{base}.{counters[base]}"
            else:
                extras[rule] = extras.get(rule, 0) + 1
                finding_id = f"X-{extras[rule]:02d}"
                category = FindingCategory.INCOMPATIBILITY
                severity = Severity.LOW
            if item.get("severity"):
                severity = Severity(item["severity"])
            devices = item.get("devices", [])
            vendor = ""
            if devices:
                device = ctx.devices.get(devices[0])
                vendor = device.vendor.value if device else ""
            findings.append(
                Finding(
                    id=finding_id,
                    category=category,
                    severity=severity,
                    title=item.get("title", ""),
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
