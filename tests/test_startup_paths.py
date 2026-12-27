"""Pruebas del arranque seguro y portable (Fase 12, T12.1).

Dos cosas se comprueban aqui:

- **Portabilidad**: `db_path` e `inventory_path` se resuelven contra la raiz
  del proyecto, no contra el directorio de trabajo desde el que se arranca.
- **Arranque sin TLS**: si el servidor se enlaza fuera del bucle local y no hay
  TLS, el arranque avisa (WARNING); con NETSEC_REQUIRE_TLS=1 el arranque falla.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path

import pytest

from backend.api.main import create_app, is_loopback_host
from backend.core.config import PROJECT_ROOT, get_settings


@pytest.fixture(autouse=True)
def entorno_y_cache():
    """Restaura el entorno y la cache de la configuracion al terminar."""
    guardados = dict(os.environ)
    get_settings.cache_clear()
    yield
    for clave in [clave for clave in os.environ if clave not in guardados]:
        del os.environ[clave]
    for clave, valor in guardados.items():
        if os.environ.get(clave) != valor:
            os.environ[clave] = valor
    get_settings.cache_clear()


# ---------------------------------------------------------------------------
# Rutas absolutas (C-01)
# ---------------------------------------------------------------------------


def test_arrancar_desde_otro_directorio_usa_las_rutas_del_proyecto(tmp_path, monkeypatch):
    """La base y el inventario son los del proyecto, no los del directorio actual."""
    otro = tmp_path / "otro_directorio"
    otro.mkdir()
    # Decoys: si el arrancase se resolviera contra el directorio actual,
    # acabaria usando estos ficheros.
    (otro / "inventory.yaml").write_text("equipos: []\n", encoding="utf-8")
    (otro / "data").mkdir()
    (otro / "data" / "netsec_atlas.db").write_bytes(b"falso")

    monkeypatch.chdir(otro)
    monkeypatch.delenv("NETSEC_DB_PATH", raising=False)
    monkeypatch.delenv("NETSEC_INVENTORY", raising=False)
    get_settings.cache_clear()

    settings = get_settings()
    assert Path(settings.db_path).resolve() == (
        PROJECT_ROOT / "data" / "netsec_atlas.db"
    ).resolve()
    assert Path(settings.inventory_path).resolve() == (
        PROJECT_ROOT / "inventory.yaml"
    ).resolve()
    # Nada se ha resuelto contra el directorio de trabajo actual.
    assert str(tmp_path) not in settings.db_path
    assert str(tmp_path) not in settings.inventory_path


def test_la_aplicacion_arrancada_usa_las_rutas_del_proyecto(tmp_path, monkeypatch):
    """El estado de la aplicacion toma la base y el inventario del proyecto."""
    otro = tmp_path / "otro_directorio"
    otro.mkdir()
    monkeypatch.chdir(otro)
    monkeypatch.delenv("NETSEC_DB_PATH", raising=False)
    monkeypatch.delenv("NETSEC_INVENTORY", raising=False)
    get_settings.cache_clear()

    from backend.api.deps import AppState

    estado = AppState()
    assert Path(estado.settings.db_path).resolve() == (
        PROJECT_ROOT / "data" / "netsec_atlas.db"
    ).resolve()
    assert Path(estado.settings.inventory_path).resolve() == (
        PROJECT_ROOT / "inventory.yaml"
    ).resolve()


def test_una_ruta_relativa_se_resuelve_contra_el_proyecto(tmp_path, monkeypatch):
    """Una ruta relativa se ancla a la raiz del proyecto, no al CWD."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("NETSEC_DB_PATH", "data/netsec_atlas.db")
    monkeypatch.setenv("NETSEC_INVENTORY", "inventory.yaml")
    get_settings.cache_clear()

    settings = get_settings()
    assert Path(settings.db_path).resolve() == (
        PROJECT_ROOT / "data" / "netsec_atlas.db"
    ).resolve()
    assert Path(settings.inventory_path).resolve() == (
        PROJECT_ROOT / "inventory.yaml"
    ).resolve()


# ---------------------------------------------------------------------------
# Aviso y endurecimiento del arranque (C-02)
# ---------------------------------------------------------------------------


def test_los_hosts_de_bucle_local_se_reconocen():
    """Solo el bucle local es privado; 0.0.0.0 y :: exponen el servidor."""
    assert is_loopback_host("127.0.0.1")
    assert is_loopback_host("127.0.0.5")
    assert is_loopback_host("localhost")
    assert is_loopback_host("::1")
    assert not is_loopback_host("0.0.0.0")
    assert not is_loopback_host("::")
    assert not is_loopback_host("192.168.10.20")


def test_aviso_de_trafico_en_claro_fuera_del_bucle_local(monkeypatch, caplog):
    """Arrancar en 0.0.0.0 sin TLS deja un aviso visible en el log."""
    monkeypatch.setenv("NETSEC_HOST", "0.0.0.0")
    monkeypatch.delenv("NETSEC_REQUIRE_TLS", raising=False)
    monkeypatch.delenv("NETSEC_SSL_KEYFILE", raising=False)
    monkeypatch.delenv("NETSEC_SSL_CERTFILE", raising=False)
    get_settings.cache_clear()

    with caplog.at_level(logging.WARNING, logger="backend.api.main"):
        create_app()

    avisos = [registro.getMessage() for registro in caplog.records if registro.levelno == logging.WARNING]
    assert avisos, "no se registro ningun aviso de falta de TLS"
    texto = " ".join(avisos)
    assert "0.0.0.0" in texto
    assert "viaja sin cifrar" in texto
    assert "TLS" in texto
    # El aviso dice la orden exacta que hay que usar para cifrar.
    assert "--ssl-keyfile" in texto
    assert "--ssl-certfile" in texto


def test_en_el_bucle_local_no_hay_aviso_de_trafico_en_claro(monkeypatch, caplog):
    """Servirse solo en local no genera el aviso: el trafico no sale de la maquina."""
    monkeypatch.setenv("NETSEC_HOST", "127.0.0.1")
    monkeypatch.delenv("NETSEC_REQUIRE_TLS", raising=False)
    monkeypatch.delenv("NETSEC_SSL_KEYFILE", raising=False)
    monkeypatch.delenv("NETSEC_SSL_CERTFILE", raising=False)
    get_settings.cache_clear()

    with caplog.at_level(logging.WARNING, logger="backend.api.main"):
        create_app()

    avisos = [registro.getMessage() for registro in caplog.records if registro.levelno == logging.WARNING]
    assert not any("viaja sin cifrar" in aviso for aviso in avisos)


def test_require_tls_sin_tls_aborta_el_arranque(monkeypatch):
    """Con NETSEC_REQUIRE_TLS=1 y sin TLS, el arranque falla con mensaje claro."""
    monkeypatch.setenv("NETSEC_REQUIRE_TLS", "1")
    monkeypatch.delenv("NETSEC_SSL_KEYFILE", raising=False)
    monkeypatch.delenv("NETSEC_SSL_CERTFILE", raising=False)
    get_settings.cache_clear()

    with pytest.raises(RuntimeError) as error:
        create_app()

    mensaje = str(error.value)
    assert "NETSEC_REQUIRE_TLS" in mensaje
    assert "TLS" in mensaje
    assert "--ssl-keyfile" in mensaje


def test_tls_configurado_a_medias_aborta_el_arranque(monkeypatch, tmp_path):
    """Con solo una de las dos rutas de TLS no se arranca a medias."""
    clave = tmp_path / "clave.pem"
    clave.write_text("clave", encoding="utf-8")
    monkeypatch.setenv("NETSEC_SSL_KEYFILE", str(clave))
    monkeypatch.delenv("NETSEC_SSL_CERTFILE", raising=False)
    get_settings.cache_clear()

    with pytest.raises(RuntimeError) as error:
        create_app()

    assert "NETSEC_SSL_CERTFILE" in str(error.value)


def test_un_fichero_de_tls_inexistente_aborta_el_arranque(monkeypatch, tmp_path):
    """Si un fichero de TLS no existe, el arranque falla en vez de servir en claro."""
    monkeypatch.setenv("NETSEC_SSL_KEYFILE", str(tmp_path / "no-existe.key"))
    monkeypatch.setenv("NETSEC_SSL_CERTFILE", str(tmp_path / "no-existe.crt"))
    get_settings.cache_clear()

    with pytest.raises(RuntimeError) as error:
        create_app()

    mensaje = str(error.value)
    assert "no-existe.key" in mensaje
    assert "no-existe.crt" in mensaje


def test_con_tls_configurado_arranca_sin_aviso_de_trafico_en_claro(monkeypatch, tmp_path, caplog):
    """Con los dos ficheros de TLS presentes, el servidor ya no avisa de trafico en claro."""
    clave = tmp_path / "clave.pem"
    clave.write_text("clave", encoding="utf-8")
    certificado = tmp_path / "certificado.crt"
    certificado.write_text("certificado", encoding="utf-8")
    monkeypatch.setenv("NETSEC_HOST", "0.0.0.0")
    monkeypatch.setenv("NETSEC_SSL_KEYFILE", str(clave))
    monkeypatch.setenv("NETSEC_SSL_CERTFILE", str(certificado))
    monkeypatch.delenv("NETSEC_REQUIRE_TLS", raising=False)
    get_settings.cache_clear()

    with caplog.at_level(logging.WARNING, logger="backend.api.main"):
        create_app()

    avisos = [registro.getMessage() for registro in caplog.records if registro.levelno == logging.WARNING]
    assert not any("viaja sin cifrar" in aviso for aviso in avisos)


def test_require_tls_con_tls_configurado_arranca(monkeypatch, tmp_path):
    """Con TLS configurado, el requisito de TLS se cumple y el arranque se hace."""
    clave = tmp_path / "clave.pem"
    clave.write_text("clave", encoding="utf-8")
    certificado = tmp_path / "certificado.crt"
    certificado.write_text("certificado", encoding="utf-8")
    monkeypatch.setenv("NETSEC_REQUIRE_TLS", "1")
    monkeypatch.setenv("NETSEC_SSL_KEYFILE", str(clave))
    monkeypatch.setenv("NETSEC_SSL_CERTFILE", str(certificado))
    get_settings.cache_clear()

    create_app()
