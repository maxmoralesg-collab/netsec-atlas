"""Punto de entrada de NetSec Atlas.

Ejecuta el servidor en 127.0.0.1:8000 con un solo worker (requisito en Windows).
"""

from __future__ import annotations

from .core.config import get_settings


def main() -> None:
    import uvicorn

    settings = get_settings()
    uvicorn.run(
        "backend.main:app",
        host=settings.host,
        port=settings.port,
        workers=1,
        log_level="info",
    )


if __name__ == "__main__":
    main()
