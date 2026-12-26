"""Tests de la configuracion: campos nuevos, rutas absolutas y repr sin secretos."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from backend.core import config as config_module
from backend.core.config import PROJECT_ROOT as CONFIG_PROJECT_ROOT
from backend.core.config import get_settings


@pytest.fixture(autouse=True)
def _cache_de_settings_limpio():
    """get_settings() esta cacheado: hay que invalidarlo entre tests."""
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def test_campos_nuevos_se_leen_del_entorno(monkeypatch):
    monkeypatch.setenv("NETSEC_API_TOKEN", "token-de-prueba-123")
    monkeypatch.setenv("NETSEC_ALLOWED_SUBNETS", "10.0.0.0/8,192.168.0.0/16")
    monkeypatch.setenv("NETSEC_INVENTORY_DIR", str(CONFIG_PROJECT_ROOT))

    settings = get_settings()

    assert settings.api_token == "token-de-prueba-123"
    assert settings.allowed_subnets == "10.0.0.0/8,192.168.0.0/16"
    assert Path(settings.inventory_dir) == CONFIG_PROJECT_ROOT


def test_repr_no_expone_los_secretos(monkeypatch):
    monkeypatch.setenv("NETSEC_API_TOKEN", "token-de-prueba-123")
    monkeypatch.setenv("LLM_API_KEY", "llm-de-prueba-456")
    monkeypatch.setenv("NVD_API_KEY", "nvd-de-prueba-789")

    texto = repr(get_settings())

    assert "token-de-prueba-123" not in texto
    assert "llm-de-prueba-456" not in texto
    assert "nvd-de-prueba-789" not in texto
    assert "api_token" not in texto
    assert "llm_api_key" not in texto
    assert "nvd_api_key" not in texto


def test_las_rutas_son_absolutas(monkeypatch):
    monkeypatch.delenv("NETSEC_DB_PATH", raising=False)
    monkeypatch.delenv("NETSEC_INVENTORY", raising=False)
    monkeypatch.delenv("NETSEC_INVENTORY_DIR", raising=False)

    settings = get_settings()

    assert Path(settings.db_path).is_absolute()
    assert Path(settings.inventory_path).is_absolute()
    assert Path(settings.inventory_dir).is_absolute()
    assert Path(settings.db_path) == CONFIG_PROJECT_ROOT / "data" / "netsec_atlas.db"
    assert Path(settings.inventory_path) == CONFIG_PROJECT_ROOT / "inventory.yaml"
    assert Path(settings.inventory_dir) == CONFIG_PROJECT_ROOT


def test_una_ruta_absoluta_externa_se_respeta(monkeypatch, tmp_path):
    inventario = tmp_path / "inventario.yaml"
    base_datos = tmp_path / "atlas.db"
    monkeypatch.setenv("NETSEC_INVENTORY", str(inventario))
    monkeypatch.setenv("NETSEC_DB_PATH", str(base_datos))
    monkeypatch.setenv("NETSEC_INVENTORY_DIR", str(tmp_path))

    settings = get_settings()

    assert Path(settings.inventory_path) == inventario
    assert Path(settings.db_path) == base_datos
    assert Path(settings.inventory_dir) == tmp_path


def test_el_archivo_env_se_cachea(tmp_path):
    archivo = tmp_path / ".env"
    archivo.write_text("NETSEC_TEST_CACHE=uno\n", encoding="utf-8")
    config_module.clear_env_cache()

    assert config_module.load_env_file(archivo)["NETSEC_TEST_CACHE"] == "uno"

    archivo.write_text("NETSEC_TEST_CACHE=dos\n", encoding="utf-8")
    assert config_module.load_env_file(archivo)["NETSEC_TEST_CACHE"] == "uno"

    config_module.clear_env_cache()
    assert config_module.load_env_file(archivo)["NETSEC_TEST_CACHE"] == "dos"
