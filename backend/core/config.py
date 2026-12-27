"""Configuracion por variables de entorno con cargador de .env propio."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ENV_FILE = PROJECT_ROOT / ".env"

# --- Contrato de la API (Fase 12, T12.7) ---
# Version del contrato que expone la API. Un cliente puede fijarse a ella con
# el prefijo /api/v1 y detectarla con la cabecera X-API-Version. Las rutas
# /api/... se mantienen como alias compatible: no se rompen.
API_VERSION = "1"
API_VERSIONED_PATHS = ["/api/v1"]


@lru_cache(maxsize=16)
def _read_env_file(path: str) -> dict[str, str]:
    """Lee un archivo .env simple. El contenido queda cacheado: no se relee."""
    target = Path(path)
    values: dict[str, str] = {}
    if not target.exists():
        return values
    for raw_line in target.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key:
            values[key] = value
    return values


def load_env_file(path: str | os.PathLike | None = None) -> dict[str, str]:
    """Lee un archivo .env simple (cacheado). No sobreescribe variables ya presentes."""
    target = str(Path(path).expanduser()) if path else str(DEFAULT_ENV_FILE)
    return {k: v for k, v in _read_env_file(target).items() if k not in os.environ}


def clear_env_cache() -> None:
    """Olvida el .env cacheado (para recargar la configuracion a mano)."""
    _read_env_file.cache_clear()


def _env(name: str, default: str = "") -> str:
    value = os.environ.get(name)
    if value is None or value == "":
        value = load_env_file().get(name, default)
    return value


def _env_bool(name: str, default: bool = False) -> bool:
    raw = _env(name, "1" if default else "0").strip().lower()
    return raw in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    try:
        return int(_env(name, str(default)))
    except ValueError:
        return default


def _absolute_path(value: str, default: str) -> str:
    """Resuelve una ruta contra PROJECT_ROOT. Una ruta absoluta se respeta tal cual."""
    raw = (value or "").strip() or default
    path = Path(raw).expanduser()
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    return str(path.resolve())


def _optional_absolute_path(value: str) -> str:
    """Resuelve una ruta opcional contra PROJECT_ROOT. Si esta vacia, queda vacia."""
    raw = (value or "").strip()
    if not raw:
        return ""
    return _absolute_path(raw, raw)


@dataclass(frozen=True)
class Settings:
    host: str
    port: int
    db_path: str
    mode: str
    scan_ttl_min: int
    nvd_live: bool
    nvd_api_key: str = field(repr=False)
    llm_api_key: str = field(repr=False)
    llm_base_url: str
    llm_model: str
    llm_timeout: int
    inventory_path: str
    api_token: str = field(repr=False)
    allowed_subnets: str
    inventory_dir: str
    # --- Registro de eventos (despliegue en servidor) ---
    event_log: str
    event_log_max_mb: int
    syslog_host: str
    syslog_port: int
    siem_url: str
    siem_token: str = field(repr=False)
    # --- Escala y persistencia ---
    scan_concurrency: int
    conn_timeout: int
    conn_retries: int
    snapshot_retention: int
    # --- Arranque seguro (Fase 12, T12.1) ---
    require_tls: bool = False
    ssl_keyfile: str = ""
    ssl_certfile: str = ""

    @property
    def llm_enabled(self) -> bool:
        return bool(self.llm_api_key and self.llm_model)

    @property
    def tls_configured(self) -> bool:
        """True si estan configuradas las dos rutas de TLS (clave y certificado)."""
        return bool(self.ssl_keyfile and self.ssl_certfile)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings(
        host=_env("NETSEC_HOST", "127.0.0.1"),
        port=_env_int("NETSEC_PORT", 8000),
        db_path=_absolute_path(
            _env("NETSEC_DB_PATH", "data/netsec_atlas.db"), "data/netsec_atlas.db"
        ),
        mode=_env("NETSEC_MODE", "mock_lab"),
        scan_ttl_min=_env_int("NETSEC_SCAN_TTL_MIN", 15),
        nvd_live=_env_bool("NETSEC_NVD_LIVE", False),
        nvd_api_key=_env("NVD_API_KEY", ""),
        llm_api_key=_env("LLM_API_KEY", ""),
        llm_base_url=_env("LLM_BASE_URL", "https://api.openai.com/v1"),
        llm_model=_env("LLM_MODEL", ""),
        llm_timeout=_env_int("LLM_TIMEOUT", 30),
        inventory_path=_absolute_path(
            _env("NETSEC_INVENTORY", "inventory.yaml"), "inventory.yaml"
        ),
        api_token=_env("NETSEC_API_TOKEN", ""),
        allowed_subnets=_env("NETSEC_ALLOWED_SUBNETS", "").strip(),
        inventory_dir=_absolute_path(
            _env("NETSEC_INVENTORY_DIR", str(PROJECT_ROOT)), str(PROJECT_ROOT)
        ),
        event_log=_absolute_path(
            _env("NETSEC_EVENT_LOG", "data/events.jsonl"), "data/events.jsonl"
        ),
        event_log_max_mb=_env_int("NETSEC_EVENT_LOG_MAX_MB", 20),
        syslog_host=_env("NETSEC_SYSLOG_HOST", "").strip(),
        syslog_port=_env_int("NETSEC_SYSLOG_PORT", 514),
        siem_url=_env("NETSEC_SIEM_URL", "").strip(),
        siem_token=_env("NETSEC_SIEM_TOKEN", ""),
        scan_concurrency=max(1, min(16, _env_int("NETSEC_SCAN_CONCURRENCY", 8))),
        conn_timeout=max(5, _env_int("NETSEC_CONN_TIMEOUT", 15)),
        conn_retries=max(0, min(5, _env_int("NETSEC_CONN_RETRIES", 2))),
        snapshot_retention=max(1, _env_int("NETSEC_SNAPSHOT_RETENTION", 50)),
        # TLS lo termina uvicorn (--ssl-keyfile/--ssl-certfile). La app solo
        # valida que los ficheros existan y avisa si se sirve sin cifrar.
        require_tls=_env_bool("NETSEC_REQUIRE_TLS", False),
        ssl_keyfile=_optional_absolute_path(_env("NETSEC_SSL_KEYFILE", "")),
        ssl_certfile=_optional_absolute_path(_env("NETSEC_SSL_CERTFILE", "")),
    )
