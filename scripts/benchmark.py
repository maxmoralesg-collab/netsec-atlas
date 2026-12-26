"""Benchmark reproducible del escaneo.

Mide el coste real de recorrer la red para dimensionar el despliegue en un
servidor: tiempo por equipo y por comando, y el factor que aporta la
concurrencia frente a un recorrido en serie.

Uso:
    .venv/Scripts/python scripts/benchmark.py
    .venv/Scripts/python scripts/benchmark.py --scale 50 --latency 0.4
    .venv/Scripts/python scripts/benchmark.py --write

La latencia simulada reproduce lo que cuesta un viaje de ida y vuelta a un
equipo real por cada comando de solo lectura. Contra hardware real, el mismo
script con --mode inventory mide el escaneo del inventario configurado.
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
import time
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

BENCHMARKS_PATH = PROJECT_ROOT / "BENCHMARKS.md"


@dataclass
class Medida:
    escenario: str
    equipos: int
    comandos: int
    segundos: float
    segundos_recoleccion: float

    @property
    def ms_equipo(self) -> float:
        return self.segundos / max(1, self.equipos) * 1000

    @property
    def ms_comando(self) -> float:
        return self.segundos / max(1, self.comandos) * 1000

    @property
    def ms_recoleccion_equipo(self) -> float:
        return self.segundos_recoleccion / max(1, self.equipos) * 1000

    def fila(self) -> str:
        return (
            f"| {self.escenario} | {self.equipos} | {self.comandos} | "
            f"{self.segundos:.2f} | {self.ms_equipo:.0f} | {self.ms_comando:.1f} | "
            f"{self.ms_recoleccion_equipo:.0f} |"
        )


CABECERA = (
    "| Escenario | Equipos | Comandos | Total (s) | ms/equipo | ms/comando | "
    "ms/equipo (recoleccion) |"
)


def _preparar_base() -> str:
    ruta = Path(tempfile.gettempdir()) / "netsec_atlas_benchmark.db"
    if ruta.exists():
        try:
            ruta.unlink()
        except OSError:
            pass
    return str(ruta)


def _escalar_specs(escala: int) -> list:
    """Repite el laboratorio para simular mas equipos, sin hardware."""
    from backend.engine import scanner as scanner_mod

    base = scanner_mod.mock_lab_specs()
    specs = []
    for indice, spec in enumerate(base):
        specs.append(replace(spec, id=f"{spec.id}-{indice + 1:02d}"))
    for indice in range(max(0, escala - len(base))):
        origen = base[indice % len(base)]
        specs.append(replace(origen, id=f"{origen.id}-{indice + len(base) + 1:03d}"))
    return specs


def _fixture_de(equipo_id: str) -> str:
    """Del identificador escalado (ACC-ARUBA-01-04) al del laboratorio."""
    partes = equipo_id.split("-")
    if len(partes) >= 3 and partes[-1].isdigit():
        return "-".join(partes[:-1])
    return equipo_id


def medir(escala: int, latencia: float, concurrencia: int) -> Medida:
    """Ejecuta un escaneo del laboratorio (escalado) y mide los tiempos."""
    os.environ["NETSEC_DB_PATH"] = _preparar_base()
    os.environ["NETSEC_MODE"] = "mock_lab"

    from backend.core.config import get_settings

    get_settings.cache_clear()
    settings = get_settings()
    object.__setattr__(settings, "scan_concurrency", concurrencia)

    from backend.drivers.base import BaseDeviceDriver
    from backend.engine import scanner as scanner_mod

    specs = _escalar_specs(escala)
    comandos = {"total": 0}
    original_mock_output = BaseDeviceDriver._mock_output
    original_specs = scanner_mod.mock_lab_specs
    original_collect = scanner_mod.Scanner._collect
    tiempos: dict[str, float] = {}

    def mock_output(self, device_id: str, key: str, required: bool = True) -> str:
        comandos["total"] += 1
        if latencia > 0:
            time.sleep(latencia)
        return original_mock_output(self, _fixture_de(device_id), key, required)

    def collect_cronometrado(self, spec_list):
        inicio = time.perf_counter()
        resultado = original_collect(self, spec_list)
        tiempos["recoleccion"] = time.perf_counter() - inicio
        return resultado

    BaseDeviceDriver._mock_output = mock_output
    scanner_mod.mock_lab_specs = lambda: specs
    scanner_mod.Scanner._collect = collect_cronometrado
    try:
        scanner = scanner_mod.Scanner()
        inicio = time.perf_counter()
        scanner.scan("mock_lab")
        total = time.perf_counter() - inicio
    finally:
        BaseDeviceDriver._mock_output = original_mock_output
        scanner_mod.mock_lab_specs = original_specs
        scanner_mod.Scanner._collect = original_collect

    equipos = len(specs)
    escenario = f"simulado, latencia {latencia:.2f} s/comando, concurrencia {concurrencia}"
    return Medida(
        escenario=escenario,
        equipos=equipos,
        comandos=comandos["total"],
        segundos=total,
        segundos_recoleccion=tiempos.get("recoleccion", total),
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark del escaneo de NetSec Atlas")
    parser.add_argument("--scale", type=int, default=0, help="Numero de equipos simulados")
    parser.add_argument("--latency", type=float, default=0.0, help="Latencia por comando (s)")
    parser.add_argument("--concurrency", type=int, default=0, help="Equipos a la vez")
    parser.add_argument("--write", action="store_true", help="Actualiza BENCHMARKS.md")
    args = parser.parse_args()

    if args.scale or args.latency or args.concurrency:
        escenarios = [
            (args.scale or 9, args.latency, args.concurrency or 8),
        ]
    else:
        escenarios = [(9, 0.0, 8), (9, 0.4, 8), (9, 0.4, 1)]

    medidas = [medir(escala, latencia, concurrencia) for escala, latencia, concurrencia in escenarios]

    print(CABECERA)
    print("|---|---|---|---|---|---|---|")
    for medida in medidas:
        print(medida.fila())

    if args.write:
        _escribir(medidas)
        print(f"Actualizado {BENCHMARKS_PATH}")
    return 0


def _escribir(medidas: list[Medida]) -> None:
    ahora = datetime.now(timezone.utc).isoformat(timespec="seconds")
    lineas = [
        "# BENCHMARKS - NetSec Atlas",
        "",
        "Tiempos medidos con `scripts/benchmark.py`. Sirven para dimensionar el",
        "despliegue en un servidor: cuanto cuesta recorrer la red y que aporta la",
        "concurrencia frente a un recorrido en serie.",
        "",
        f"Ultima medicion: {ahora}",
        "",
        CABECERA,
        "|---|---|---|---|---|---|---|",
    ]
    for medida in medidas:
        lineas.append(medida.fila())
    lineas.extend(
        [
            "",
            "## Como reproducirlo",
            "",
            "~~~",
            ".venv/Scripts/python scripts/benchmark.py --write",
            ".venv/Scripts/python scripts/benchmark.py --scale 50 --latency 0.4 --concurrency 8 --write",
            "~~~",
            "",
            "La latencia simulada es el coste de un viaje de ida y vuelta por cada",
            "comando de solo lectura. El escenario con concurrencia 1 es el recorrido",
            "en serie: la diferencia con concurrencia 8 es el factor que aporta el",
            "escaneo concurrente.",
            "",
        ]
    )
    BENCHMARKS_PATH.write_text("\n".join(lineas), encoding="utf-8")


if __name__ == "__main__":
    raise SystemExit(main())