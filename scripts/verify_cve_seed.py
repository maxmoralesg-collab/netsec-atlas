"""Revalida la semilla local de CVEs contra la API NVD 2.0.

Falla si alguna entrada no puede confirmarse (CVE inexistente, CVSS distinto o el
producto con el que se verifico ya no aparece en el registro vigente). El CPE
verificado se toma de la propia entrada (\"cpe_prefixes\"), no del nombre del
producto, porque NVD indexa el firmware de cada familia con su propio CPE.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import httpx

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SEED_PATH = PROJECT_ROOT / "data" / "cve_seed.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
REQUEST_DELAY = 7.0


def cpe_prefix(criteria: str) -> str:
    return ":".join((criteria or "").split(":")[:5])


def extract_cvss(cve: dict) -> float | None:
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if entries:
            try:
                return float(entries[0]["cvssData"]["baseScore"])
            except (KeyError, IndexError, TypeError, ValueError):
                continue
    return None


def main() -> int:
    if not SEED_PATH.exists():
        print(f"[error] no existe la semilla {SEED_PATH}")
        return 1
    seed = json.loads(SEED_PATH.read_text(encoding="utf-8"))
    entries = seed.get("entries", [])
    failures: list[str] = []
    with httpx.Client(timeout=45, headers={"Accept": "application/json"}) as client:
        for index, entry in enumerate(entries):
            if index:
                time.sleep(REQUEST_DELAY)
            cve_id = entry["cve_id"]
            try:
                response = client.get(NVD_URL, params={"cveId": cve_id})
                response.raise_for_status()
                payload = response.json()
            except Exception as exc:
                failures.append(f"{cve_id}: error de red {exc}")
                continue
            vulnerabilities = payload.get("vulnerabilities", [])
            if not vulnerabilities:
                failures.append(f"{cve_id}: ya no existe en NVD")
                continue
            cve = vulnerabilities[0].get("cve", {})
            cvss = extract_cvss(cve)
            if entry.get("cvss") is not None and cvss is not None:
                if abs(float(entry["cvss"]) - cvss) > 0.1:
                    failures.append(f"{cve_id}: CVSS {entry['cvss']} != {cvss}")
            prefixes = {
                cpe_prefix(match.get("criteria", ""))
                for configuration in cve.get("configurations", []) or []
                for node in configuration.get("nodes", []) or []
                for match in node.get("cpeMatch", []) or []
            }
            esperados = set(entry.get("cpe_prefixes") or [])
            if not esperados:
                esperados = {
                    f"cpe:2.3:o:{entry['vendor']}:{entry['product'].replace('-', '_')}"
                }
            ausentes = esperados - prefixes
            if ausentes:
                failures.append(
                    f"{cve_id}: el producto {', '.join(sorted(ausentes))} no aparece "
                    "en las configuraciones de NVD"
                )
            if not entry.get("reviewed_at"):
                failures.append(f"{cve_id}: la entrada no tiene reviewed_at")
            print(f"[check] {cve_id}: cvss={cvss} ok")
    if failures:
        print("\nFALLOS:")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print(f"Semilla verificada: {len(entries)} entradas correctas")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
