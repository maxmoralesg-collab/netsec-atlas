"""Punto de entrada de NetSec Atlas.

Sirve la API y el frontend estatico en 127.0.0.1 con un solo proceso (requisito en
Windows). La instancia ``app`` se reexporta para que funcionen tanto
``uvicorn backend.main:app`` como ``python -m backend.main``.
"""

from __future__ import annotations

from .api.main import app
from .core.config import get_settings

__all__ = ["app", "main"]


def main() -> None:
    import uvicorn

    settings = get_settings()
    uvicorn.run(
        app,
        host=settings.host,
        port=settings.port,
        log_level="info",
    )


if __name__ == "__main__":
    main()
