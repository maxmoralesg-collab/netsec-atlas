"""Revalida la semilla local de CVEs contra la API NVD 2.0.

Falla si alguna entrada no puede confirmarse: CVE inexistente, CVSS distinto, producto
que ya no aparece en el registro vigente o rangos de version que no coinciden con los
publicados por NVD. El CPE verificado se toma de la propia entrada ("cpe_prefixes"),
no del nombre del producto, porque NVD indexa el firmware de cada familia con su
propio CPE.

Uso:
    python scripts/verify_cve_seed.py                        # con red
    python scripts/verify_cve_seed.py --seed data/cve_seed.json
    python scripts/verify_cve_seed.py --offline              # sin red, con data/nvd_raw/

El modo offline revalida la semilla contra las copias locales de las respuestas
crudas de NVD (data/nvd_raw/<CVE-ID>.json). Si no existe la copia de un CVE se dice
explicitamente cual no se puede revalidar y el script termina con codigo distinto de
cero: nunca se inventa un resultado.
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
    NVD_MIN_INTERVAL,
    NVD_URL,
    NvdRateLimiter,
    cpe_prefix,
    extract_cvss,
    extract_ranges,
)

DEFAULT_SEED = PROJECT_ROOT / "data" / "cve_seed.json"
DEFAULT_RAW_DIR = PROJECT_ROOT / "data" / "nvd_raw"


def canonical(entry: dict) -> str:
    """Clave comparable de un rango de version."""
    return json.dumps(entry, sort_keys=True, ensure_ascii=False)


def compare_ranges(local: list[dict], remote: list[dict]) -> list[str]:
    """Diferencias entre los rangos locales y los que publica NVD."""
    local_set = {canonical(entry) for entry in local or []}
    remote_set = {canonical(entry) for entry in remote or []}
    problemas: list[str] = []
    for missing in sorted(local_set - remote_set):
        problemas.append(f"rango local ausente en NVD: {missing}")
    for extra in sorted(remote_set - local_set):
        problemas.append(f"rango publicado por NVD y ausente en la semilla: {extra}")
    return problemas


def prefixes_of(entry: dict) -> list[str]:
    """Prefijos CPE con los que se verifico la entrada."""
    esperados = list(entry.get("cpe_prefixes") or [])
    if not esperados:
        esperados = [
            f"cpe:2.3:o:{entry.get('vendor', '')}:"
            f"{str(entry.get('product', '')).replace('-', '_')}"
        ]
    return esperados


def load_raw(raw_dir: Path, cve_id: str) -> dict | None:
    """Copia local de la respuesta cruda de NVD para un CVE."""
    path = raw_dir / f"{cve_id}.json"
    if not path.exists():
        return None
    try:
        return dict(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError):
        return None


def fetch_cve(
    client: httpx.Client, cve_id: str, limiter: NvdRateLimiter, timeout: int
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
                print(f"[aviso] {cve_id}: NVD limita el ritmo, reintentando")
                limiter.sleep(NVD_MIN_INTERVAL)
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


def check_entry(entry: dict, cve: dict, source_label: str) -> list[str]:
    """Compara una entrada de la semilla con el CVE publicado por NVD."""
    failures: list[str] = []
    cve_id = entry.get("cve_id", "")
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
    esperados = set(prefixes_of(entry))
    ausentes = esperados - prefixes
    if ausentes:
        failures.append(
            f"{cve_id}: el producto {', '.join(sorted(ausentes))} no aparece "
            "en las configuraciones de NVD"
        )
    remotos = extract_ranges(cve, sorted(esperados))
    problemas = compare_ranges(list(entry.get("affected_ranges") or []), remotos)
    for problema in problemas:
        failures.append(f"{cve_id} ({source_label}): {problema}")
    if not entry.get("reviewed_at"):
        failures.append(f"{cve_id}: la entrada no tiene reviewed_at")
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Revalida la semilla de CVEs contra NVD 2.0"
    )
    parser.add_argument("--seed", default=str(DEFAULT_SEED), help="semilla a verificar")
    parser.add_argument(
        "--offline",
        action="store_true",
        help="revalida contra las copias locales de data/nvd_raw sin tocar la red",
    )
    parser.add_argument("--raw-dir", default=str(DEFAULT_RAW_DIR))
    args = parser.parse_args()

    seed_path = Path(args.seed)
    raw_dir = Path(args.raw_dir)
    if not seed_path.exists():
        print(f"[error] no existe la semilla {seed_path}")
        return 1
    try:
        seed = json.loads(seed_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[error] no se pudo leer la semilla {seed_path}: {exc}")
        return 1
    entries = seed.get("entries", []) if isinstance(seed, dict) else list(seed)

    failures: list[str] = []
    if args.offline:
        for entry in entries:
            cve_id = entry.get("cve_id", "")
            payload = load_raw(raw_dir, cve_id)
            if payload is None:
                failures.append(
                    f"{cve_id}: no hay copia local en {raw_dir}, no se puede revalidar"
                )
                print(f"[check] {cve_id}: sin copia local, no se puede revalidar")
                continue
            vulnerabilities = payload.get("vulnerabilities", [])
            if not vulnerabilities:
                failures.append(f"{cve_id}: la copia local no contiene el registro")
                continue
            cve = vulnerabilities[0].get("cve", {})
            fallos = check_entry(entry, cve, "offline")
            failures.extend(fallos)
            print(f"[check] {cve_id}: {'ok' if not fallos else 'FALLO'}")
    else:
        limiter = NvdRateLimiter()
        with httpx.Client(
            timeout=45, headers={"Accept": "application/json"}, follow_redirects=True
        ) as client:
            for entry in entries:
                cve_id = entry.get("cve_id", "")
                payload = fetch_cve(client, cve_id, limiter, 45)
                if payload is None:
                    failures.append(f"{cve_id}: error de red al consultar NVD")
                    continue
                vulnerabilities = payload.get("vulnerabilities", [])
                if not vulnerabilities:
                    failures.append(f"{cve_id}: ya no existe en NVD")
                    continue
                cve = vulnerabilities[0].get("cve", {})
                fallos = check_entry(entry, cve, "nvd")
                failures.extend(fallos)
                print(f"[check] {cve_id}: {'ok' if not fallos else 'FALLO'}")

    if failures:
        print("\nFALLOS:")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    modo = "offline" if args.offline else "NVD"
    print(f"Semilla verificada contra {modo}: {len(entries)} entradas correctas")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
