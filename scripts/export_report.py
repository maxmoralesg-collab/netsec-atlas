"""Exporta el informe HTML de un snapshot a un fichero.

Usa el generador del backend (``backend/api/routes_report.py``): el script no
duplica la logica del informe, solo resuelve el snapshot y escribe el fichero.

Funciona sin red y sin hardware: solo lee la base SQLite del historico.

Uso:
    python scripts/export_report.py --last --out artifacts/informe.html
    python scripts/export_report.py --snapshot 42 --out informe.html
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.api.routes_report import build_report_html
from backend.core.config import get_settings
from backend.db.storage import Storage


def _resolve_snapshot(storage, snapshot: int | None, ultimo: bool) -> int:
    """Devuelve el id del snapshot a exportar.

    Lanza ``LookupError`` con un mensaje claro si no hay ningun snapshot o si
    el pedido no existe.
    """
    if ultimo:
        snapshot_id = storage.latest_snapshot_id()
        if snapshot_id is None:
            raise LookupError(
                "No hay ningun snapshot en la base de datos: ejecuta un escaneo antes de exportar."
            )
        return snapshot_id
    if storage.snapshot_summary(snapshot) is None:
        disponibles = [fila["id"] for fila in storage.list_snapshots(10)]
        detalle = (
            " Snapshots disponibles: " + ", ".join(str(item) for item in disponibles) + "."
            if disponibles
            else " La base de datos no tiene snapshots."
        )
        raise LookupError(f"Snapshot inexistente: {snapshot}.{detalle}")
    return snapshot


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Exporta el informe HTML de un snapshot de NetSec Atlas"
    )
    grupo = parser.add_mutually_exclusive_group(required=True)
    grupo.add_argument("--snapshot", type=int, help="Identificador del snapshot a exportar")
    grupo.add_argument(
        "--last", action="store_true", help="Exporta el snapshot mas reciente"
    )
    parser.add_argument("--out", required=True, help="Ruta del fichero HTML de salida")
    parser.add_argument(
        "--cliente", default="", help="Nombre del cliente o del entorno (portada del informe)"
    )
    parser.add_argument(
        "--db", default=None, help="Ruta alterna de la base de datos (por defecto la configurada)"
    )
    args = parser.parse_args(argv)

    db_path = args.db or get_settings().db_path
    storage = Storage(db_path)
    try:
        try:
            snapshot_id = _resolve_snapshot(storage, args.snapshot, args.last)
        except LookupError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        # Sin --cliente, la portada usa el modo del snapshot ("Entorno mock_lab").
        contenido = build_report_html(storage, snapshot_id, client_name=args.cliente)
    finally:
        storage.close()

    destino = Path(args.out)
    if destino.parent and str(destino.parent):
        destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_text(contenido, encoding="utf-8")
    print(
        f"Informe generado: {destino} (snapshot {snapshot_id}, {len(contenido)} bytes, "
        f"sin dependencias externas)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
