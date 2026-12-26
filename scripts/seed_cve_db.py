"""Siembra la base local de CVEs desde la API oficial NVD 2.0 y el catalogo KEV.

Uso:
    python scripts/seed_cve_db.py [--out data/cve_seed.json]

Regla dura: una entrada solo se escribe si se pudo verificar contra NVD y se le asocia
un rango de versiones concreto para el producto. Sin ranges la entrada se descarta.
Cada entrada guarda el CPE con el que se verifico (\"cpe_prefixes\") para que el
verificador pueda revalidarla sin adivinar el nombre del producto.
"""

from __future__ import annotations

import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = PROJECT_ROOT / "data" / "cve_seed.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# Espera minima entre peticiones para respetar el limite anonimo de NVD (5 req / 30 s).
REQUEST_DELAY = 7.0

# Cada objetivo lleva los prefijos CPE reales con los que NVD publica el producto.
# "product" es la clave interna de la plataforma (la que usa backend/engine/cve_checker.py).
TARGETS = [
    {"cve_id": "CVE-2024-21762", "vendor": "fortinet", "product": "fortios",
     "cpe_prefixes": ["cpe:2.3:o:fortinet:fortios"]},
    {"cve_id": "CVE-2024-47575", "vendor": "fortinet", "product": "fortimanager",
     "cpe_prefixes": ["cpe:2.3:a:fortinet:fortimanager"]},
    {"cve_id": "CVE-2023-41570", "vendor": "mikrotik", "product": "routeros",
     "cpe_prefixes": ["cpe:2.3:o:mikrotik:routeros"]},
    {"cve_id": "CVE-2026-67278", "vendor": "mikrotik", "product": "routeros",
     "cpe_prefixes": ["cpe:2.3:o:mikrotik:routeros"]},
    {"cve_id": "CVE-2023-20198", "vendor": "cisco", "product": "ios-xe",
     "cpe_prefixes": ["cpe:2.3:o:cisco:ios_xe"]},
    {"cve_id": "CVE-2022-23679", "vendor": "aruba", "product": "aos-cx",
     "cpe_prefixes": ["cpe:2.3:o:arubanetworks:aos-cx"]},
    {"cve_id": "CVE-2022-23680", "vendor": "aruba", "product": "aos-cx",
     "cpe_prefixes": ["cpe:2.3:o:arubanetworks:aos-cx"]},
    {"cve_id": "CVE-2022-23681", "vendor": "aruba", "product": "aos-cx",
     "cpe_prefixes": ["cpe:2.3:o:arubanetworks:aos-cx"]},
    {"cve_id": "CVE-2022-23682", "vendor": "aruba", "product": "aos-cx",
     "cpe_prefixes": ["cpe:2.3:o:arubanetworks:aos-cx"]},
    {"cve_id": "CVE-2022-23684", "vendor": "aruba", "product": "aos-cx",
     "cpe_prefixes": ["cpe:2.3:o:arubanetworks:aos-cx"]},
    {"cve_id": "CVE-2021-29143", "vendor": "aruba", "product": "aos-cx",
     "cpe_prefixes": ["cpe:2.3:o:arubanetworks:aos-cx_firmware"]},
    {"cve_id": "CVE-2016-6178", "vendor": "huawei", "product": "vrp",
     "cpe_prefixes": [
         "cpe:2.3:o:huawei:ne40e_firmware",
         "cpe:2.3:o:huawei:cx600_firmware",
         "cpe:2.3:o:huawei:ne5000e_firmware",
     ]},
]


def cpe_prefix(criteria: str) -> str:
    parts = (criteria or "").split(":")
    return ":".join(parts[:5])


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


def extract_summary(cve: dict) -> str:
    for description in cve.get("descriptions", []):
        if description.get("lang") == "en":
            return description.get("value", "")
    return ""


def extract_ranges(cve: dict, prefixes: list[str]) -> list[dict]:
    """Extrae los rangos de version afectados para los prefijos CPE dados."""
    ranges: list[dict] = []
    seen: set[str] = set()
    wanted = set(prefixes)
    for configuration in cve.get("configurations", []) or []:
        for node in configuration.get("nodes", []) or []:
            for cpe_match in node.get("cpeMatch", []) or []:
                criteria = cpe_match.get("criteria", "")
                if cpe_prefix(criteria) not in wanted:
                    continue
                if not cpe_match.get("vulnerable", True):
                    continue
                introduced = cpe_match.get("versionStartIncluding")
                fixed_exclusive = cpe_match.get("versionEndExcluding")
                fixed_inclusive = cpe_match.get("versionEndIncluding")
                parts = criteria.split(":")
                version = parts[5] if len(parts) > 5 else ""
                if introduced or fixed_exclusive or fixed_inclusive:
                    entry = {}
                    if introduced:
                        entry["introduced"] = introduced
                    if fixed_exclusive:
                        entry["fixed_exclusive"] = fixed_exclusive
                    if fixed_inclusive:
                        entry["fixed_inclusive"] = fixed_inclusive
                elif version and version not in ("*", "-"):
                    entry = {"exact": version}
                else:
                    continue
                key = json.dumps(entry, sort_keys=True)
                if key in seen:
                    continue
                seen.add(key)
                ranges.append(entry)
    return ranges


def fetch_kev(client: httpx.Client) -> set[str]:
    try:
        response = client.get(KEV_URL, timeout=60)
        response.raise_for_status()
        payload = response.json()
    except Exception as exc:  # pragma: no cover - depende de la red
        print(f"[aviso] no se pudo leer el catalogo KEV: {exc}")
        return set()
    return {
        item.get("cveID", "")
        for item in payload.get("vulnerabilities", [])
        if item.get("cveID")
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Siembra data/cve_seed.json desde NVD 2.0")
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    parser.add_argument("--delay", type=float, default=REQUEST_DELAY)
    args = parser.parse_args()

    headers = {"Accept": "application/json"}
    api_key = ""
    try:
        from backend.core.config import get_settings

        api_key = get_settings().nvd_api_key
    except Exception:
        api_key = ""
    if api_key:
        headers["apiKey"] = api_key

    ahora = datetime.now(timezone.utc).isoformat(timespec="seconds")
    entries: list[dict] = []
    with httpx.Client(timeout=45, headers=headers, follow_redirects=True) as client:
        kev_ids = fetch_kev(client)
        print(f"KEV: {len(kev_ids)} entradas")
        for index, target in enumerate(TARGETS):
            if index:
                time.sleep(args.delay)
            try:
                response = client.get(NVD_URL, params={"cveId": target["cve_id"]})
                response.raise_for_status()
                payload = response.json()
            except Exception as exc:
                print(f"[error] {target['cve_id']}: {exc}")
                continue
            vulnerabilities = payload.get("vulnerabilities", [])
            if not vulnerabilities:
                print(f"[skip] {target['cve_id']}: sin registro en NVD")
                continue
            cve = vulnerabilities[0].get("cve", {})
            ranges = extract_ranges(cve, target["cpe_prefixes"])
            if not ranges:
                print(
                    f"[skip] {target['cve_id']}: sin rangos para "
                    f"{', '.join(target['cpe_prefixes'])}"
                )
                continue
            cvss = extract_cvss(cve)
            fixed = ""
            for entry in ranges:
                if entry.get("fixed_exclusive"):
                    fixed = entry["fixed_exclusive"]
                    break
                if entry.get("fixed_inclusive"):
                    fixed = entry["fixed_inclusive"]
                    break
            entries.append(
                {
                    "cve_id": target["cve_id"],
                    "vendor": target["vendor"],
                    "product": target["product"],
                    "cpe_prefixes": target["cpe_prefixes"],
                    "cvss": cvss,
                    "affected_ranges": ranges,
                    "fixed_version": fixed,
                    "summary": extract_summary(cve),
                    "url": f"https://nvd.nist.gov/vuln/detail/{target['cve_id']}",
                    "known_exploited": target["cve_id"] in kev_ids,
                    "verified": True,
                    "source": "nvd",
                    "fetched_at": ahora,
                    "reviewed_at": ahora,
                }
            )
            print(
                f"[ok] {target['cve_id']} cvss={cvss} kev={target['cve_id'] in kev_ids} "
                f"ranges={len(ranges)}"
            )

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(
            {
                "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "source": "NVD API 2.0 + CISA KEV",
                "entries": entries,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"Escritas {len(entries)} entradas verificadas en {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
