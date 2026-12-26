"""Regenera la matriz golden del laboratorio.

La matriz golden congela las detecciones esperadas del laboratorio simulado: el
numero de hallazgos por categoria y severidad, el equipo y la regla de cada
hallazgo, y los casos negativos (lo que NO debe reportarse). Un cambio de regla
que mueve una detecion rompe la suite hasta que la matriz se revise a mano.

Uso:
    .venv/Scripts/python scripts/regenerate_golden.py
    .venv/Scripts/python scripts/regenerate_golden.py --verificar
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

GOLDEN_PATH = PROJECT_ROOT / "tests" / "golden" / "mock_lab_matrix.json"


def construir_matriz() -> dict:
    """Ejecuta el escaneo del laboratorio y extrae la matriz de detecciones."""
    from backend.engine.scanner import Scanner

    scanner = Scanner()
    resultado = scanner.scan("mock_lab")
    grafo = resultado.graph

    hallazgos = []
    for finding in sorted(grafo.findings, key=lambda f: (f.category.value, f.severity.value, f.id)):
        hallazgos.append(
            {
                "id": finding.id,
                "categoria": finding.category.value,
                "severidad": finding.severity.value,
                "titulo": finding.title,
                "equipos": sorted(finding.devices),
                "enlace": finding.link_id,
                "remediacion": bool(finding.remediation),
            }
        )

    return {
        "descripcion": "Matriz golden del laboratorio simulado (mock_lab).",
        "modo": "mock_lab",
        "conteos": {
            "equipos": len(grafo.nodes),
            "enlaces": len(grafo.edges),
            "hallazgos": len(grafo.findings),
            "criticos": len([f for f in grafo.findings if f.severity.value == "CRITICAL"]),
            "alertas_cve": len(grafo.cve_alerts),
            "errores": len(resultado.errors),
        },
        "por_categoria": dict(Counter(f.category.value for f in grafo.findings)),
        "por_severidad": dict(Counter(f.severity.value for f in grafo.findings)),
        "hallazgos": hallazgos,
        "equipos_con_alerta": sorted({e for f in grafo.findings for e in f.devices}),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Regenera la matriz golden del laboratorio.")
    parser.add_argument(
        "--verificar",
        action="store_true",
        help="No escribe: comprueba si la matriz guardada sigue siendo la actual.",
    )
    args = parser.parse_args()

    matriz = construir_matriz()
    GOLDEN_PATH.parent.mkdir(parents=True, exist_ok=True)

    if args.verificar:
        if not GOLDEN_PATH.exists():
            print("No hay matriz golden guardada.")
            return 1
        guardada = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))
        if guardada == matriz:
            print("La matriz golden esta al dia.")
            return 0
        print("La matriz golden ha cambiado. Revisa el diff y regenerala si es correcto.")
        return 1

    GOLDEN_PATH.write_text(
        json.dumps(matriz, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(f"Matriz golden escrita en {GOLDEN_PATH}")
    print(
        f"  {matriz['conteos']['hallazgos']} hallazgos, "
        f"{matriz['conteos']['equipos']} equipos, {matriz['conteos']['enlaces']} enlaces"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
