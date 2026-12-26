"""Tests del enmascarado de secretos y de la idempotencia de configure_logging."""

from __future__ import annotations

import io
import logging
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from backend.core.logging import SecretMaskFilter, configure_logging

SECRET = "clave-ultra-secreta-987"
UVICORN_LOGGERS = ("uvicorn", "uvicorn.error", "uvicorn.access")


def _record(msg, args=None, exc_info=None) -> logging.LogRecord:
    return logging.LogRecord("netsec.test", logging.INFO, __file__, 1, msg, args, exc_info)


def test_el_secreto_del_mensaje_queda_enmascarado():
    record = _record("password=%s", (SECRET,))

    SecretMaskFilter().filter(record)

    assert SECRET not in record.getMessage()
    assert "***REDACTED***" in record.getMessage()


def test_el_secreto_de_los_argumentos_queda_enmascarado():
    record = _record("credenciales: %s", ("password=" + SECRET,))

    SecretMaskFilter().filter(record)

    assert SECRET not in record.getMessage()
    assert "***REDACTED***" in record.getMessage()


def test_el_secreto_de_exc_info_queda_enmascarado():
    try:
        raise RuntimeError("password=" + SECRET)
    except RuntimeError:
        exc_info = sys.exc_info()
    record = _record("fallo de autenticacion", None, exc_info)

    SecretMaskFilter().filter(record)
    salida = logging.Formatter("%(message)s").format(record)

    assert SECRET not in salida
    assert "***REDACTED***" in salida


@pytest.mark.parametrize("name", UVICORN_LOGGERS)
def test_configure_logging_aplica_el_filtro_a_uvicorn(name):
    configure_logging(logging.INFO)

    logger = logging.getLogger(name)

    assert any(isinstance(f, SecretMaskFilter) for f in logger.filters)


def test_el_registro_de_uvicorn_queda_enmascarado():
    configure_logging(logging.INFO)
    logger = logging.getLogger("uvicorn.access")
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(message)s"))
    propagate = logger.propagate
    logger.addHandler(handler)
    logger.propagate = False
    try:
        logger.info("password=%s", SECRET)
    finally:
        logger.removeHandler(handler)
        logger.propagate = propagate

    salida = stream.getvalue()

    assert SECRET not in salida
    assert "***REDACTED***" in salida


def test_configure_logging_no_duplica_handlers_ni_filtros():
    configure_logging(logging.INFO)
    root = logging.getLogger()
    handlers = len(root.handlers)
    filtros = [len(h.filters) for h in root.handlers]
    filtros_uvicorn = {
        name: len(logging.getLogger(name).filters) for name in UVICORN_LOGGERS
    }

    configure_logging(logging.INFO)
    configure_logging(logging.INFO)

    assert len(root.handlers) == handlers
    assert [len(h.filters) for h in root.handlers] == filtros
    assert {
        name: len(logging.getLogger(name).filters) for name in UVICORN_LOGGERS
    } == filtros_uvicorn
    for handler in root.handlers:
        assert (
            sum(1 for f in handler.filters if isinstance(f, SecretMaskFilter)) <= 1
        )
