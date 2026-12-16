"""Verificador de CVEs y firmware pendiente.

Convierte las alertas del verificador de CVEs en hallazgos de la categoria cve_update.
"""

from __future__ import annotations

from ..auditor_context import AuditContext
from ...models.schemas import Severity

RULE_CVE = "cve.vulnerable_or_outdated"


def analyze(ctx: AuditContext, checker) -> tuple[list[dict], list]:
    findings: list[dict] = []
    alerts = []
    for device_id, device in ctx.devices.items():
        for alert in checker.check(device):
            alerts.append(alert)
            is_update = alert.cve_id.startswith("UPDATE-")
            findings.append(
                {
                    "rule": RULE_CVE,
                    "title": (
                        f"Firmware pendiente de actualizacion en {device_id}"
                        if is_update
                        else f"{alert.cve_id} afecta a {device_id}"
                    ),
                    "description": (
                        alert.summary
                        or f"El firmware {device.os_version} de {device_id} esta afectado."
                    ),
                    "devices": [device_id],
                    "link_id": None,
                    "evidence": [
                        f"{device_id}: {device.os_name} {device.os_version}",
                        f"{alert.cve_id} cvss={alert.cvss} kev={alert.known_exploited}",
                    ],
                    "context": {},
                    "severity": alert.severity.value,
                    "reference": alert.url,
                }
            )
    return findings, alerts
