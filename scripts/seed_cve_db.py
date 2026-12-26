"""Siembra la base local de CVEs desde la API oficial NVD 2.0 y el catalogo KEV.

Uso:
    python scripts/seed_cve_db.py [--out data/cve_seed.json] [--raw-dir data/nvd_raw]

Regla dura: una entrada solo se escribe si se pudo verificar contra NVD y se le asocia
un rango de versiones concreto para el producto. Sin ranges la entrada se descarta.
Cada entrada guarda el CPE con el que se verifico ("cpe_prefixes") para que el
verificador pueda revalidarla sin adivinar el nombre del producto.

Ademas, cada respuesta cruda de la API 2.0 se guarda en
`data/nvd_raw/<CVE-ID>.json`: esa copia es la que permite revalidar la semilla sin
tocar la red (ver scripts/verify_cve_seed.py --offline).

Se respeta el limite de la API 2.0 de NVD: 5 peticiones por 30 s sin clave y 50 por
30 s con clave, con una pausa minima de 6 s entre peticiones. Un 429 se espera y se
reintenta una sola vez.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import httpx

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.engine.cve_checker import (  # noqa: E402
    KEV_URL,
    NVD_MIN_INTERVAL,
    NVD_URL,
    NvdRateLimiter,
    derive_fixed_version,
    extract_cvss,
    extract_ranges,
    extract_summary,
)

DEFAULT_OUT = PROJECT_ROOT / "data" / "cve_seed.json"
DEFAULT_RAW_DIR = PROJECT_ROOT / "data" / "nvd_raw"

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


def save_raw_response(cve_id: str, payload: dict, raw_dir: Path) -> Path:
    """Guarda la respuesta cruda de la API 2.0 para la revalidacion offline."""
    raw_dir.mkdir(parents=True, exist_ok=True)
    path = raw_dir / f"{cve_id}.json"
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return path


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


def fetch_cve(
    client: httpx.Client,
    cve_id: str,
    limiter: NvdRateLimiter,
    timeout: int,
) -> dict | None:
    """Descarga un CVE de NVD. Ante un 429 espera y reintenta una sola vez."""
    for intento in (1, 2):
        limiter.wait()
        try:
            response = client.get(NVD_URL, params={"cveId": cve_id}, timeout=timeout)
        except Exception as exc:
            print(f"[error] {cve_id}: error de red {exc}")
            return None
        if response.status_code == 429:
            if intento == 1:
                espera = _retry_after_seconds(response.headers.get("retry-after"))
                print(f"[aviso] {cve_id}: NVD limita el ritmo, esperando {espera:.0f} s")
                limiter.sleep(espera or NVD_MIN_INTERVAL)
                continue
            print(f"[error] {cve_id}: NVD sigue limitando, se omite")
            return None
        try:
            response.raise_for_status()
            return dict(response.json())
        except Exception as exc:
            print(f"[error] {cve_id}: {exc}")
            return None
    return None


def _retry_after_seconds(value: str | None) -> float:
    """Segundos indicados por la cabecera Retry-After."""
    if not value:
        return 0.0
    try:
        return max(0.0, float(value))
    except (TypeError, ValueError):
        return 0.0


def main() -> int:
    parser = argparse.ArgumentParser(description="Siembra data/cve_seed.json desde NVD 2.0")
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    parser.add_argument("--raw-dir", default=str(DEFAULT_RAW_DIR))
    parser.add_argument("--delay", type=float, default=None,
                        help="Pausa minima entre peticiones (por defecto la de NVD)")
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

    min_interval = args.delay if args.delay is not None else NVD_MIN_INTERVAL
    limiter = NvdRateLimiter(api_key=api_key, min_interval=min_interval)
    raw_dir = Path(args.raw_dir)

    ahora = datetime.now(timezone.utc).isoformat(timespec="seconds")
    entries: list[dict] = []
    with httpx.Client(timeout=45, headers=headers, follow_redirects=True) as client:
        kev_ids = fetch_kev(client)
        print(f"KEV: {len(kev_ids)} entradas")
        for target in TARGETS:
            cve_id = target["cve_id"]
            payload = fetch_cve(client, cve_id, limiter, 45)
            if payload is None:
                continue
            save_raw_response(cve_id, payload, raw_dir)
            vulnerabilities = payload.get("vulnerabilities", [])
            if not vulnerabilities:
                print(f"[skip] {cve_id}: sin registro en NVD")
                continue
            cve = vulnerabilities[0].get("cve", {})
            ranges = extract_ranges(cve, target["cpe_prefixes"])
            if not ranges:
                print(
                    f"[skip] {cve_id}: sin rangos para "
                    f"{', '.join(target['cpe_prefixes'])}"
                )
                continue
            cvss = extract_cvss(cve)
            entries.append(
                {
                    "cve_id": cve_id,
                    "vendor": target["vendor"],
                    "product": target["product"],
                    "cpe_prefixes": target["cpe_prefixes"],
                    "cvss": cvss,
                    "affected_ranges": ranges,
                    "fixed_version": derive_fixed_version(ranges),
                    "summary": extract_summary(cve),
                    "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                    "known_exploited": cve_id in kev_ids,
                    "verified": True,
                    "source": "nvd",
                    "fetched_at": ahora,
                    "reviewed_at": ahora,
                }
            )
            print(
                f"[ok] {cve_id} cvss={cvss} kev={cve_id in kev_ids} "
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
    print(f"Copias crudas de NVD en {raw_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
