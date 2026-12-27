"""Configuracion compartida de los tests."""

from __future__ import annotations

import contextlib
import os
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

# La base de pruebas lleva el PID en el nombre: dos ejecuciones de pytest en
# paralelo (por ejemplo, varios agentes a la vez) no se pisan el fichero y una
# no bloquea a la otra con "WinError 32".
_TEST_DB = Path(tempfile.gettempdir()) / f"netsec_atlas_test_{os.getpid()}.db"
if _TEST_DB.exists():
    with contextlib.suppress(OSError):
        _TEST_DB.unlink()
os.environ["NETSEC_DB_PATH"] = str(_TEST_DB)
os.environ["NETSEC_MODE"] = "mock_lab"
os.environ["NETSEC_SCAN_TTL_MIN"] = "0"
os.environ["NETSEC_API_TOKEN"] = "token-de-prueba"
os.environ["NETSEC_INVENTORY_DIR"] = str(PROJECT_ROOT)

import contextlib

import pytest


@pytest.fixture(scope="session")
def storage():
    from backend.db.storage import Storage

    store = Storage(os.environ["NETSEC_DB_PATH"])
    yield store
    store.close()


@pytest.fixture(scope="session")
def scan_result(storage):
    from backend.engine.scanner import Scanner

    scanner = Scanner(storage=storage)
    result = scanner.scan("mock_lab")
    return result


@pytest.fixture(scope="session")
def graph(scan_result):
    return scan_result.graph


@pytest.fixture(scope="session")
def app():
    from backend.api.main import create_app

    return create_app()


@pytest.fixture(scope="session")
def client(app):
    from fastapi.testclient import TestClient

    with TestClient(app) as test_client:
        # La cookie de sesion se entrega al cargar la interfaz del navegador.
        test_client.get("/")
        test_client.post("/api/scan", json={"mode": "mock_lab", "force": True})
        yield test_client


@pytest.fixture(scope="session")
def cleanup_db():
    yield
    if _TEST_DB.exists():
        with contextlib.suppress(OSError):
            _TEST_DB.unlink()
