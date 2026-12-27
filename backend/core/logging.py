"""Logging con enmascaramiento automatico de secretos."""

from __future__ import annotations

import logging
import sys
import traceback
from typing import Any

from .safety import sanitize_secrets

SECRET_MASK_FILTER_NAME = "netsec.secret_mask"
UVICORN_LOGGER_NAMES = ("uvicorn", "uvicorn.error", "uvicorn.access")


def _mask_value(value: Any) -> Any:
    """Enmascara un valor de texto. Los demas tipos se dejan intactos."""
    if isinstance(value, str):
        return sanitize_secrets(value)
    return value


def _mask_args(args: Any) -> Any:
    """Enmascara los argumentos de un record sin romper el formato %."""
    if isinstance(args, dict):
        return {k: _mask_value(v) for k, v in args.items()}
    if isinstance(args, tuple):
        return tuple(_mask_value(a) for a in args)
    return args


def _format_exception(exc_info: Any) -> str:
    """Formatea una excepcion con su traza."""
    try:
        return "".join(
            traceback.format_exception(exc_info[0], exc_info[1], exc_info[2])
        )
    except Exception:  # pragma: no cover - nunca debe romper el logging
        return ""


class SecretMaskFilter(logging.Filter):
    """Enmascara secretos en el mensaje, en los argumentos y en la traza."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            record.msg = self._masked_message(record)
            if record.exc_info:
                record.exc_text = sanitize_secrets(_format_exception(record.exc_info))
            elif record.exc_text:
                record.exc_text = sanitize_secrets(record.exc_text)
            if record.stack_info:
                record.stack_info = sanitize_secrets(record.stack_info)
        except Exception:  # pragma: no cover - el logging nunca debe romper la app
            pass
        return True

    @staticmethod
    def _masked_message(record: logging.LogRecord) -> str:
        """Compone el mensaje final y lo enmascara.

        Se formatea antes de enmascarar: enmascarar la Plantilla romperia el
        formato % y dejaria el secreto sin enmascarar. Los argumentos se
        vacian porque el mensaje ya esta compuesto.
        """
        record.args = _mask_args(record.args)
        try:
            message = record.getMessage()
        except Exception:
            message = str(record.msg)
        record.args = None
        return sanitize_secrets(message)


def _ensure_filter(target: Any) -> None:
    """Anade el filtro de enmascarado una sola vez (idempotente)."""
    if not any(isinstance(f, SecretMaskFilter) for f in target.filters):
        target.addFilter(SecretMaskFilter())


def configure_logging(level: int = logging.INFO) -> None:
    """Configura el logging raiz y el de uvicorn. Es idempotente."""
    root = logging.getLogger()
    if not root.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)-7s %(name)s | %(message)s")
        )
        handler.addFilter(SecretMaskFilter())
        root.addHandler(handler)
    else:
        for existente in root.handlers:
            _ensure_filter(existente)
    for name in UVICORN_LOGGER_NAMES:
        logger = logging.getLogger(name)
        _ensure_filter(logger)
        for propio in logger.handlers:
            _ensure_filter(propio)
        logger.setLevel(level)
    root.setLevel(level)


def get_logger(name: str) -> logging.Logger:
    logger = logging.getLogger(name)
    _ensure_filter(logger)
    return logger
