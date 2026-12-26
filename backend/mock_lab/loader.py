"""Carga del laboratorio simulado.

Los fixtures usan la sintaxis real de cada fabricante, de modo que los parsers probados
en los tests son exactamente los que se usarian contra hardware.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parent
FIXTURES_DIR = LAB_DIR / "fixtures"
TOPOLOGY_FILE = LAB_DIR / "chile_corp_topology.json"


@lru_cache(maxsize=1)
def load_topology() -> dict:
    """Devuelve la topologia declarada del laboratorio."""
    return json.loads(TOPOLOGY_FILE.read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def device_specs() -> list[dict]:
    return load_topology()["devices"]


@lru_cache(maxsize=1)
def expected_links() -> list[dict]:
    return load_topology()["links"]


@lru_cache(maxsize=1)
def injected_faults() -> list[dict]:
    return load_topology().get("injected_faults", [])


@lru_cache(maxsize=128)
def get_output(device_id: str, key: str, required: bool = True) -> str:
    """Devuelve el contenido de un fixture. Busca .txt y luego .json.

    Un fixture ausente no se devuelve en silencio: si el dato es obligatorio
    lanza FileNotFoundError nombrando el fixture que falta, para que el equipo
    no aparezca como "ok" con cero interfaces.
    """
    base = FIXTURES_DIR / device_id
    text_path = base / f"{key}.txt"
    if text_path.exists():
        return text_path.read_text(encoding="utf-8")
    json_path = base / f"{key}.json"
    if json_path.exists():
        return json_path.read_text(encoding="utf-8")
    if required:
        raise FileNotFoundError(f"Fixture no encontrado: {device_id}/{key}.txt")
    return ""


def fixture_exists(device_id: str) -> bool:
    return (FIXTURES_DIR / device_id).is_dir()
