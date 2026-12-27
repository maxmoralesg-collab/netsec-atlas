"""Mide la cobertura de los transportes sin instalar nada.

El repositorio no depende de pytest-cov, asi que la cobertura se mide con el
modulo trace de la biblioteca estandar: se ejecutan las pruebas de los
transportes instrumentando linea a linea y se cuenta que porcentaje de cada
fichero llego a ejecutarse.

Uso:
    .venv/Scripts/python scripts/measure_transport_coverage.py
"""

from __future__ import annotations

import ast
import sys
import trace
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

TRANSPORTES = (
    "backend/drivers/transports/ssh.py",
    "backend/drivers/transports/rest.py",
    "backend/drivers/transports/netconf.py",
)


def _lineas_ejecutables(ruta: Path) -> set[int]:
    """Lineas del fichero con alguna sentencia (aproximacion de la cobertura)."""
    arbol = ast.parse(ruta.read_text(encoding="utf-8"))
    lineas: set[int] = set()
    for nodo in ast.walk(arbol):
        if isinstance(nodo, ast.stmt) and not isinstance(nodo, ast.Expr):
            lineas.add(nodo.lineno)
    return lineas


def _conteo_de(counts: dict, ruta: Path) -> dict:
    """Lineas ejecutadas de un fichero.

    El recuento de trace viene como {(fichero, linea): veces}; el nombre del
    fichero no siempre es la ruta absoluta, asi que se compara por su final.
    """
    import os

    destino = os.path.join("transports", ruta.name)
    lineas: dict[int, int] = {}
    for clave, veces in counts.items():
        nombre, linea = clave
        candidato = os.path.normcase(os.path.normpath(str(nombre)))
        if candidato.endswith(destino):
            lineas[int(linea)] = int(veces)
    return lineas


def main() -> int:
    import pytest

    trazador = trace.Trace(count=1, trace=0)
    codigo = trazador.runfunc(pytest.main, ["tests/test_transports.py", "-q"])

    print("| Transporte | Lineas ejecutables | Ejecutadas | Cobertura |")
    print("|---|---|---|---|")
    peor = 100.0
    for relativo in TRANSPORTES:
        ruta = PROJECT_ROOT / relativo
        ejecutables = _lineas_ejecutables(ruta)
        conteo = _conteo_de(trazador.results().counts, ruta)
        ejecutadas = {linea for linea, veces in conteo.items() if veces > 0 and linea in ejecutables}
        porcentaje = 100.0 * len(ejecutadas) / max(1, len(ejecutables))
        peor = min(peor, porcentaje)
        print(f"| {relativo} | {len(ejecutables)} | {len(ejecutadas)} | {porcentaje:.1f} % |")

    if codigo != 0:
        print("Las pruebas de los transportes fallaron.")
        return codigo
    if peor <= 0:
        print("FALLO: algun transporte sigue sin cobertura.")
        return 1
    print(f"Cobertura minima de los transportes: {peor:.1f} %")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
