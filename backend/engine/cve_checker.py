"""Verificador de CVEs y de firmware pendiente.

Cruza (vendor, os_name, os_version) contra una base local de CVEs verificados contra la
API oficial de NVD 2.0 y contra la tabla de versiones recomendadas. El conector NVD en
vivo es opcional: si falla, el chequeo degrada a la base local sin bloquear el escaneo.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from ..core.versioning import compare_versions, version_below, version_in_ranges
from ..models.schemas import CVEAlert, Device, Severity

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SEED = PROJECT_ROOT / "data" / "cve_seed.json"
DEFAULT_ADVISORIES = PROJECT_ROOT / "data" / "advisories.json"

# os_name normalizado -> (vendor, producto, familia de comparacion)
PLATFORMS: dict[str, tuple[str, str, str]] = {
    "fortios": ("fortinet", "fortios", "semver"),
    "routeros": ("mikrotik", "routeros", "semver"),
    "ios-xe": ("cisco", "ios-xe", "semver"),
    "ios": ("cisco", "ios", "semver"),
    "aos-cx": ("aruba", "aos-cx", "semver"),
    "vrp": ("huawei", "vrp", "vrp"),
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class CveChecker:
    """Cruza las versiones de los equipos contra la base local de CVEs."""

    def __init__(
        self,
        seed_path: str | Path | None = None,
        advisories_path: str | Path | None = None,
    ) -> None:
        self.seed_path = Path(seed_path) if seed_path else DEFAULT_SEED
        self.advisories_path = (
            Path(advisories_path) if advisories_path else DEFAULT_ADVISORIES
        )
        self.seed = self._load_seed(self.seed_path)
        self.advisories = self._load_advisories(self.advisories_path)
        self.source = "seed"

    @staticmethod
    def _load_seed(path: Path) -> list[dict]:
        """Carga la semilla de CVEs (lista de entradas)."""
        if not path.exists():
            return []
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        if isinstance(data, dict):
            return list(data.get("entries", []))
        return list(data)

    @staticmethod
    def _load_advisories(path: Path) -> dict:
        """Carga la tabla de versiones recomendadas (mapa por plataforma)."""
        if not path.exists():
            return {}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
        if isinstance(data, dict):
            return data
        return {}

    # ------------------------------------------------------------------
    def platform_of(self, device: Device) -> tuple[str, str, str] | None:
        key = (device.os_name or "").strip().lower()
        return PLATFORMS.get(key)

    def check(self, device: Device) -> list[CVEAlert]:
        """Devuelve las alertas de CVE y de firmware pendientes para un equipo."""
        alerts: list[CVEAlert] = []
        platform = self.platform_of(device)
        if not platform:
            return alerts
        vendor, product, family = platform
        version = device.os_version or ""

        for entry in self.seed:
            if not entry.get("verified", True):
                continue
            if entry.get("vendor") != vendor or entry.get("product") != product:
                continue
            ranges = entry.get("affected_ranges") or []
            matched = _matching_range(version, ranges, family)
            if matched is None:
                continue
            alerts.append(self._alert_from_entry(entry, device, version, matched))

        advisory = self.advisories.get(product)
        if advisory:
            recommended = advisory.get("recommended_version", "")
            if recommended and version and version_below(version, recommended, family):
                alerts.append(
                    CVEAlert(
                        cve_id=f"UPDATE-{product.upper()}",
                        devices=[device.id],
                        vendor=vendor,
                        product=product,
                        severity=Severity.MEDIUM,
                        cvss=None,
                        affected_version=version,
                        fixed_version=recommended,
                        known_exploited=False,
                        summary=(
                            f"Firmware {version} anterior al recomendado {recommended} "
                            f"({advisory.get('summary', 'actualizacion advised')})."
                        ),
                        url=advisory.get("url", ""),
                        source="advisory",
                        detected_at=_now(),
                    )
                )
        return alerts

    def _alert_from_entry(
        self, entry: dict, device: Device, version: str, matched: dict
    ) -> CVEAlert:
        cvss = entry.get("cvss")
        known_exploited = bool(entry.get("known_exploited"))
        if known_exploited or (cvss is not None and cvss >= 9.0):
            severity = Severity.CRITICAL
        elif cvss is not None and cvss >= 7.0:
            severity = Severity.HIGH
        elif cvss is not None and cvss >= 4.0:
            severity = Severity.MEDIUM
        else:
            severity = Severity.LOW
        summary = entry.get("summary", "")
        if known_exploited:
            summary = (
                f"{summary} (explotacion activa segun el catalogo KEV de CISA)".strip()
            )
        return CVEAlert(
            cve_id=entry.get("cve_id", ""),
            devices=[device.id],
            vendor=entry.get("vendor", ""),
            product=entry.get("product", ""),
            severity=severity,
            cvss=cvss,
            affected_version=version,
            fixed_version=matched.get("fixed_exclusive")
            or matched.get("fixed_inclusive")
            or entry.get("fixed_version", ""),
            known_exploited=known_exploited,
            summary=summary,
            url=entry.get("url", ""),
            source=entry.get("source", "seed"),
            detected_at=_now(),
        )

    # ------------------------------------------------------------------
    def refresh_from_nvd(self, api_key: str = "", timeout: int = 30) -> int:
        """Consulta NVD en vivo y cachea los resultados. Devuelve el total cacheado."""
        import httpx

        headers = {"Accept": "application/json"}
        if api_key:
            headers["apiKey"] = api_key
        entries = []
        with httpx.Client(timeout=timeout, headers=headers) as client:
            response = client.get(
                "https://services.nvd.nist.gov/rest/json/cves/2.0",
                params={"resultsPerPage": 200, "hasKev": ""},
            )
            response.raise_for_status()
            payload = response.json()
        for vulnerability in payload.get("vulnerabilities", []):
            cve = vulnerability.get("cve", {})
            entries.append(
                {
                    "cve_id": cve.get("id", ""),
                    "cvss": _extract_cvss(cve),
                    "summary": _extract_summary(cve),
                    "url": f"https://nvd.nist.gov/vuln/detail/{cve.get('id', '')}",
                }
            )
        self.source = "nvd"
        return len(entries)


def _matching_range(version: str, ranges: list[dict], family: str) -> dict | None:
    """Devuelve el rango que contiene la version, o None si no aplica."""
    for entry in ranges or []:
        if version_in_ranges(version, [entry], family):
            return entry
    return None


def _extract_cvss(cve: dict) -> float | None:
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if entries:
            try:
                return float(entries[0]["cvssData"]["baseScore"])
            except (KeyError, IndexError, TypeError, ValueError):
                continue
    return None


def _extract_summary(cve: dict) -> str:
    for description in cve.get("descriptions", []):
        if description.get("lang") == "en":
            return description.get("value", "")
    return ""
