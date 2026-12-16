"""Logging con enmascaramiento automatico de secretos."""

from __future__ import annotations

import logging
import sys

from .safety import sanitize_secrets

SECRET_MASK_FILTER_NAME = "netsec.secret_mask"


class SecretMaskFilter(logging.Filter):
    """Enmascara secretos en todos los mensajes de log."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            record.msg = sanitize_secrets(str(record.msg))
            if record.args:
                if isinstance(record.args, dict):
                    record.args = {
                        k: sanitize_secrets(str(v)) for k, v in record.args.items()
                    }
                else:
                    record.args = tuple(sanitize_secrets(str(a)) for a in record.args)
        except Exception:  # pragma: no cover - el logging nunca debe romper la app
            pass
        return True


def configure_logging(level: int = logging.INFO) -> None:
    root = logging.getLogger()
    if not root.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)-7s %(name)s | %(message)s")
        )
        handler.addFilter(SecretMaskFilter())
        root.addHandler(handler)
    root.setLevel(level)
    for logger_name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        logging.getLogger(logger_name).setLevel(level)


def get_logger(name: str) -> logging.Logger:
    logger = logging.getLogger(name)
    if not any(isinstance(f, SecretMaskFilter) for f in logger.filters):
        logger.addFilter(SecretMaskFilter())
    return logger
