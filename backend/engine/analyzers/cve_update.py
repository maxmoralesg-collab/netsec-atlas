"""Verificador de CVEs y firmware pendiente.

Convierte las alertas del verificador de CVEs en hallazgos de la categoria cve_update.

La familia de plataforma se resuelve a partir de device.os_name (no del fabricante):
"IOS" es la familia cisco/ios y "IOS-XE" la familia cisco/ios-xe, cada una con su
propia entrada en la tabla de versiones recomendadas.
"""

from __future__ import annotations

from ..auditor_context import AuditContext
from ...models.schemas import Severity

RULE_CVE = "cve.vulnerable_or_outdated"

# os_name -> clave canonica de plataforma (la que usa data/advisories.json).
PLATFORM_ALIASES: dict[str, str] = {
    "ios": "ios",
    "ios xe": "ios-xe",
    "ios-xe": "ios-xe",
    "iosxe": "ios-xe",
    "routeros": "routeros",
    "fortios": "fortios",
    "aos-cx": "aos-cx",
    "aoscx": "aos-cx",
    "vrp": "vrp",
}


def platform_key(device) -> str:
    """Clave de plataforma canonica del equipo segun su os_name."""
    raw = (device.os_name or "").strip().lower()
    return PLATFORM_ALIASES.get(raw, raw)


def analyze(ctx: AuditContext, checker) -> tuple[list[dict], list]:
    findings: list[dict] = []
    alerts = []
    for device_id, device in ctx.devices.items():
        device_alerts = checker.check(device)
        if not device_alerts:
            # El equipo no tiene cobertura con el os_name declarado: se reintenta con
            # la clave canonica de plataforma (por ejemplo "IOS XE" -> "ios-xe").
            canonical = platform_key(device)
            if canonical and canonical != (device.os_name or "").strip().lower():
                probe = device.model_copy(update={"os_name": canonical})
                device_alerts = checker.check(probe)
        for alert in device_alerts:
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
                        f"{device_id}: {device.os_name} {device.os_version} "
                        f"(plataforma {platform_key(device)})",
                        f"{alert.cve_id} cvss={alert.cvss} kev={alert.known_exploited}",
                    ],
                    "context": {},
                    "severity": alert.severity.value,
                    "reference": alert.url,
                }
            )
    return findings, alerts
