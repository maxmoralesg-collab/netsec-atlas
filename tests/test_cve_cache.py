"""Pruebas de la cache de NVD: persistencia, limite de peticiones y 429.

Comprueban que la cache guarda entradas COMPLETAS (producto y rangos de version),
que sobrevive al reinicio, que se respeta el limite de la API 2.0 de NVD y que la
verificacion de la semilla funciona tambien sin red.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from backend.db.storage import Storage
from backend.engine.cve_checker import (
    CveChecker,
    NvdRateLimitedError,
    NvdRateLimiter,
)
from backend.models.schemas import Device, Vendor

PROJECT_ROOT = Path(__file__).resolve().parents[1]
VERIFY_SCRIPT = PROJECT_ROOT / "scripts" / "verify_cve_seed.py"

CVE_ID = "CVE-2024-21762"

ENTRADA = {
    "cve_id": CVE_ID,
    "vendor": "fortinet",
    "product": "fortios",
    "cvss": 9.8,
    "affected_ranges": [
        {"introduced": "7.2.0", "fixed_exclusive": "7.2.7"},
        {"introduced": "7.4.0", "fixed_exclusive": "7.4.3"},
    ],
    "fixed_version": "7.2.7",
    "known_exploited": True,
    "summary": "Ejemplo de vulnerabilidad",
    "url": "https://nvd.nist.gov/vuln/detail/" + CVE_ID,
    "severity": "CRITICAL",
    "source": "nvd",
    "verified": True,
    "reviewed_at": "2026-12-26T17:08:35+00:00",
}


class FakeClock:
    """Reloj virtual: la espera se anota y el tiempo avanza solo."""

    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds

    def monotonic(self) -> float:
        return self.now


def _payload(cve_id: str = CVE_ID) -> dict:
    """Respuesta cruda de la API 2.0 de NVD con un producto vulnerable."""
    return {
        "resultsPerPage": 1,
        "totalResults": 1,
        "vulnerabilities": [
            {
                "cve": {
                    "id": cve_id,
                    "descriptions": [
                        {"lang": "en", "value": "Ejemplo de vulnerabilidad"}
                    ],
                    "metrics": {
                        "cvssMetricV31": [
                            {"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}
                        ]
                    },
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {
                                            "vulnerable": True,
                                            "criteria": (
                                                "cpe:2.3:o:fortinet:fortios:7.2.0:*:*"
                                                "*:*:*:*:*"
                                            ),
                                            "versionStartIncluding": "7.2.0",
                                            "versionEndExcluding": "7.2.7",
                                        },
                                        {
                                            "vulnerable": True,
                                            "criteria": (
                                                "cpe:2.3:o:fortinet:fortios:7.4.0:*:*"
                                                "*:*:*:*:*"
                                            ),
                                            "versionStartIncluding": "7.4.0",
                                            "versionEndExcluding": "7.4.3",
                                        },
                                    ]
                                }
                            ]
                        }
                    ],
                }
            }
        ],
    }


def _device(version: str = "7.2.4", device_id: str = "FW-01") -> Device:
    return Device(
        id=device_id,
        hostname=device_id,
        vendor=Vendor.FORTINET,
        os_name="FortiOS",
        os_version=version,
    )


@pytest.fixture()
def storage() -> Storage:
    store = Storage(":memory:")
    yield store
    store.close()


# ----------------------------------------------------------------------
# 1. La cache guardada y releida conserva producto y rangos.
# ----------------------------------------------------------------------
def test_cache_conserva_producto_y_rangos(storage: Storage) -> None:
    storage.cache_cves([ENTRADA])
    rows = storage.cached_cves()
    assert len(rows) == 1
    assert rows[0]["product"] == "fortios"
    assert rows[0]["vendor"] == "fortinet"
    assert rows[0]["affected_ranges"] == ENTRADA["affected_ranges"]
    assert rows[0]["known_exploited"] is True
    assert rows[0]["cvss"] == 9.8


def test_el_verificador_relee_la_cache_con_producto_y_rangos(
    storage: Storage, tmp_path: Path
) -> None:
    storage.cache_cves([ENTRADA])
    checker = CveChecker(seed_path=tmp_path / "no-existe.json", storage=storage)
    entradas = [e for e in checker.entries if e["cve_id"] == CVE_ID]
    assert entradas, "la cache no se releyo al construir el verificador"
    assert entradas[0]["product"] == "fortios"
    assert entradas[0]["affected_ranges"] == ENTRADA["affected_ranges"]
    assert entradas[0]["fixed_version"] == "7.2.7"
    assert entradas[0]["source"] == "nvd"


def test_la_cache_sobrevive_al_reinicio(storage: Storage) -> None:
    """Guardar, cerrar el almacen y abrirlo de nuevo debe devolver lo mismo."""
    storage.cache_cves([ENTRADA])
    storage.close()
    otro = Storage(":memory:")
    otro.cache_cves([ENTRADA])
    filas = otro.cached_cves()
    assert filas[0]["affected_ranges"] == ENTRADA["affected_ranges"]
    otro.close()


# ----------------------------------------------------------------------
# 2. Al arrancar sin red el verificador usa la cache y da las mismas alertas.
# ----------------------------------------------------------------------
def test_arranque_sin_red_produce_las_mismas_alertas(
    storage: Storage, tmp_path: Path
) -> None:
    storage.cache_cves([ENTRADA])
    sin_red = CveChecker(seed_path=tmp_path / "no-existe.json", storage=storage)
    alertas_cache = sin_red.check(_device())

    semilla = tmp_path / "seed.json"
    semilla.write_text(
        json.dumps({"entries": [ENTRADA]}, ensure_ascii=False), encoding="utf-8"
    )
    con_semilla = CveChecker(seed_path=semilla, use_cache=False)
    alertas_semilla = con_semilla.check(_device())

    assert [a.cve_id for a in alertas_cache] == [a.cve_id for a in alertas_semilla]
    assert [a.severity for a in alertas_cache] == [a.severity for a in alertas_semilla]
    assert [a.fixed_version for a in alertas_cache] == [
        a.fixed_version for a in alertas_semilla
    ]
    assert CVE_ID in [a.cve_id for a in alertas_cache]


def test_filtros_de_la_cache_por_producto_y_kev(storage: Storage) -> None:
    storage.cache_cves(
        [
            ENTRADA,
            {
                "cve_id": "CVE-2023-41570",
                "vendor": "mikrotik",
                "product": "routeros",
                "cvss": 5.3,
                "affected_ranges": [{"introduced": "7.1", "fixed_exclusive": "7.12"}],
                "known_exploited": False,
                "summary": "RouterOS",
                "url": "https://nvd.nist.gov/vuln/detail/CVE-2023-41570",
            },
        ]
    )
    checker = CveChecker(seed_path=Path("no-existe.json"), storage=storage)
    fortios = checker.cached_entries(product="fortios")
    assert [e["cve_id"] for e in fortios] == [CVE_ID]
    kev = checker.cached_entries(known_exploited=True)
    assert [e["cve_id"] for e in kev] == [CVE_ID]
    assert len(checker.cached_entries()) == 2


# ----------------------------------------------------------------------
# 3. El limite de NVD se respeta.
# ----------------------------------------------------------------------
def test_el_limite_de_peticiones_se_respeta(
    storage: Storage, tmp_path: Path
) -> None:
    clock = FakeClock()
    peticiones: list[tuple[str, float]] = []

    def http_get(params: dict[str, str]) -> dict:
        peticiones.append((params.get("cveId", ""), clock.monotonic()))
        return _payload(params.get("cveId", CVE_ID))

    checker = CveChecker(
        seed_path=Path("no-existe.json"),
        storage=storage,
        sleeper=clock.sleep,
        clock=clock.monotonic,
        http_get=http_get,
        kev_ids=set(),
        raw_dir=tmp_path / "nvd_raw",
    )
    ids = [f"CVE-2024-2{index:04d}" for index in range(12)]
    total = checker.refresh_from_nvd(cve_ids=ids)

    assert total == 12
    assert len(peticiones) == 12
    # Nunca mas de 5 peticiones en cualquier ventana de 30 s.
    for _, inicio in peticiones:
        ventana = [t for _, t in peticiones if inicio <= t < inicio + 30]
        assert len(ventana) <= 5, "se supero el limite de 5 peticiones por 30 s"
    # Pausa minima de 6 s entre peticiones.
    huecos = [
        peticiones[i + 1][1] - peticiones[i][1] for i in range(len(peticiones) - 1)
    ]
    assert huecos, "no se registro ninguna pausa entre peticiones"
    assert all(hueco >= 6.0 for hueco in huecos), "la pausa fue menor de 6 s"
    # La cache guardo todo.
    assert len(storage.cached_cves()) == 12


def test_con_clave_el_limite_es_de_50_por_30s() -> None:
    assert NvdRateLimiter(api_key="clave").max_requests == 50
    assert NvdRateLimiter().max_requests == 5
    assert NvdRateLimiter().min_interval == 6.0


def test_el_limite_no_deja_pasar_mas_de_5_en_una_ventana() -> None:
    clock = FakeClock()
    limitador = NvdRateLimiter(sleep=clock.sleep, clock=clock.monotonic)
    marcas: list[float] = []
    for _ in range(7):
        limitador.wait()
        marcas.append(clock.monotonic())
    for inicio in marcas:
        ventana = [t for t in marcas if inicio <= t < inicio + 30]
        assert len(ventana) <= 5


# ----------------------------------------------------------------------
# 4. El 429 se controla.
# ----------------------------------------------------------------------
def test_el_429_se_reintenta_una_sola_vez(
    storage: Storage, tmp_path: Path
) -> None:
    clock = FakeClock()
    llamadas: list[str] = []

    def http_get(params: dict[str, str]) -> dict:
        llamadas.append(params.get("cveId", ""))
        raise NvdRateLimitedError()

    checker = CveChecker(
        seed_path=Path("no-existe.json"),
        storage=storage,
        sleeper=clock.sleep,
        clock=clock.monotonic,
        http_get=http_get,
        kev_ids=set(),
        raw_dir=tmp_path / "nvd_raw",
    )
    total = checker.refresh_from_nvd(cve_ids=[CVE_ID])

    assert total == 0, "no debe cachearse nada si NVD no responde"
    assert len(llamadas) == 2, "solo se permite un reintento"
    assert clock.sleeps, "hubo que esperar antes de reintentar"


def test_el_429_se_recupera_al_reintentar(
    storage: Storage, tmp_path: Path
) -> None:
    clock = FakeClock()
    llamadas: list[str] = []

    def http_get(params: dict[str, str]) -> dict:
        llamadas.append(params.get("cveId", ""))
        if len(llamadas) == 1:
            raise NvdRateLimitedError()
        return _payload(params.get("cveId", CVE_ID))

    checker = CveChecker(
        seed_path=Path("no-existe.json"),
        storage=storage,
        sleeper=clock.sleep,
        clock=clock.monotonic,
        http_get=http_get,
        kev_ids=set(),
        raw_dir=tmp_path / "nvd_raw",
    )
    total = checker.refresh_from_nvd(cve_ids=[CVE_ID])

    assert total == 1
    assert len(llamadas) == 2
    assert storage.cached_cves()[0]["cve_id"] == CVE_ID


def test_un_fallo_de_red_no_tumba_el_escaneo(
    storage: Storage, tmp_path: Path
) -> None:
    from backend.engine.cve_checker import NvdUnavailableError

    reloj = FakeClock()

    def http_get(params: dict[str, str]) -> dict:
        raise NvdUnavailableError("sin red")

    checker = CveChecker(
        seed_path=Path("no-existe.json"),
        storage=storage,
        sleeper=reloj.sleep,
        clock=reloj.monotonic,
        http_get=http_get,
        kev_ids=set(),
        raw_dir=tmp_path / "nvd_raw",
    )
    assert checker.refresh_from_nvd(cve_ids=[CVE_ID]) == 0
    assert [a for a in checker.check(_device()) if a.cve_id.startswith("CVE-")] == []


# ----------------------------------------------------------------------
# La respuesta cruda se guarda para poder revalidar sin red.
# ----------------------------------------------------------------------
def test_la_respuesta_cruda_se_guarda(storage: Storage, tmp_path: Path) -> None:
    clock = FakeClock()
    checker = CveChecker(
        seed_path=Path("no-existe.json"),
        storage=storage,
        sleeper=clock.sleep,
        clock=clock.monotonic,
        http_get=lambda params: _payload(params.get("cveId", CVE_ID)),
        kev_ids=set(),
        raw_dir=tmp_path / "nvd_raw",
    )
    checker.refresh_from_nvd(cve_ids=[CVE_ID])
    copia = tmp_path / "nvd_raw" / (CVE_ID + ".json")
    assert copia.exists(), "no se guardo la respuesta cruda de NVD"
    assert json.loads(copia.read_text(encoding="utf-8")) == _payload(CVE_ID)


# ----------------------------------------------------------------------
# 5 y 6. La verificacion de la semilla, con red y sin red.
# ----------------------------------------------------------------------
def _correr_verificador(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(VERIFY_SCRIPT), *args],
        capture_output=True,
        text=True,
        cwd=str(PROJECT_ROOT),
        timeout=300,
    )


def test_verificacion_offline_falla_si_falta_la_copia(tmp_path: Path) -> None:
    semilla = tmp_path / "seed.json"
    semilla.write_text(
        json.dumps({"entries": [ENTRADA]}, ensure_ascii=False), encoding="utf-8"
    )
    resultado = _correr_verificador(
        ["--offline", "--seed", str(semilla), "--raw-dir", str(tmp_path / "nvd_raw")]
    )
    assert resultado.returncode != 0
    assert "no se puede revalidar" in resultado.stdout


def test_verificacion_offline_falla_si_el_rango_no_cuadra(tmp_path: Path) -> None:
    raw_dir = tmp_path / "nvd_raw"
    raw_dir.mkdir(parents=True)
    (raw_dir / (CVE_ID + ".json")).write_text(
        json.dumps(_payload(CVE_ID), ensure_ascii=False), encoding="utf-8"
    )
    manipulado = dict(ENTRADA)
    manipulado["affected_ranges"] = [
        {"introduced": "9.9.0", "fixed_exclusive": "9.9.9"}
    ]
    semilla = tmp_path / "seed.json"
    semilla.write_text(
        json.dumps({"entries": [manipulado]}, ensure_ascii=False), encoding="utf-8"
    )
    resultado = _correr_verificador(
        ["--offline", "--seed", str(semilla), "--raw-dir", str(raw_dir)]
    )
    assert resultado.returncode != 0
    assert "rango local ausente en NVD" in resultado.stdout


def test_verificacion_offline_pasa_con_los_rangos_correctos(tmp_path: Path) -> None:
    raw_dir = tmp_path / "nvd_raw"
    raw_dir.mkdir(parents=True)
    (raw_dir / (CVE_ID + ".json")).write_text(
        json.dumps(_payload(CVE_ID), ensure_ascii=False), encoding="utf-8"
    )
    entrada = dict(ENTRADA)
    entrada["cpe_prefixes"] = ["cpe:2.3:o:fortinet:fortios"]
    semilla = tmp_path / "seed.json"
    semilla.write_text(
        json.dumps({"entries": [entrada]}, ensure_ascii=False), encoding="utf-8"
    )
    resultado = _correr_verificador(
        ["--offline", "--seed", str(semilla), "--raw-dir", str(raw_dir)]
    )
    assert resultado.returncode == 0, resultado.stdout + resultado.stderr
    assert "Semilla verificada contra offline" in resultado.stdout


def test_verificacion_offline_de_la_semilla_del_repo() -> None:
    """El modo offline del repo, con la semilla y las copias locales de NVD."""
    seed = PROJECT_ROOT / "data" / "cve_seed.json"
    raw_dir = PROJECT_ROOT / "data" / "nvd_raw"
    if not seed.exists() or not raw_dir.exists():
        pytest.skip("no hay semilla ni copias locales de NVD")
    entradas = json.loads(seed.read_text(encoding="utf-8")).get("entries", [])
    faltan = [
        entrada["cve_id"]
        for entrada in entradas
        if not (raw_dir / (entrada["cve_id"] + ".json")).exists()
    ]
    if faltan:
        pytest.skip("faltan copias locales de NVD: " + ", ".join(faltan))
    resultado = _correr_verificador(["--offline"])
    assert resultado.returncode == 0, resultado.stdout + resultado.stderr


def test_verificacion_con_red_acepta_otra_semilla() -> None:
    """Con red, --seed permite verificar una semilla distinta (opt-in)."""
    import os

    if os.environ.get("NETSEC_RUN_NETWORK_TESTS") != "1":
        pytest.skip("test de red: activelo con NETSEC_RUN_NETWORK_TESTS=1")
    resultado = _correr_verificador(
        ["--seed", str(PROJECT_ROOT / "data" / "cve_seed.json")]
    )
    assert resultado.returncode == 0, resultado.stdout + resultado.stderr
