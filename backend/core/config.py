"""Configuracion por variables de entorno con cargador de .env propio."""

from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def load_env_file(path: str | os.PathLike | None = None) -> dict[str, str]:
    """Lee un archivo .env simple. No sobreescribe variables ya presentes."""
    target = Path(path) if path else PROJECT_ROOT / ".env"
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
        if key and key not in os.environ:
            values[key] = value
    return values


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


@dataclass(frozen=True)
class Settings:
    host: str
    port: int
    db_path: str
    mode: str
    scan_ttl_min: int
    nvd_live: bool
    nvd_api_key: str
    llm_api_key: str
    llm_base_url: str
    llm_model: str
    llm_timeout: int
    inventory_path: str

    @property
    def llm_enabled(self) -> bool:
        return bool(self.llm_api_key and self.llm_model)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings(
        host=_env("NETSEC_HOST", "127.0.0.1"),
        port=_env_int("NETSEC_PORT", 8000),
        db_path=_env("NETSEC_DB_PATH", "data/netsec_atlas.db"),
        mode=_env("NETSEC_MODE", "mock_lab"),
        scan_ttl_min=_env_int("NETSEC_SCAN_TTL_MIN", 15),
        nvd_live=_env_bool("NETSEC_NVD_LIVE", False),
        nvd_api_key=_env("NVD_API_KEY", ""),
        llm_api_key=_env("LLM_API_KEY", ""),
        llm_base_url=_env("LLM_BASE_URL", "https://api.openai.com/v1"),
        llm_model=_env("LLM_MODEL", ""),
        llm_timeout=_env_int("LLM_TIMEOUT", 30),
        inventory_path=_env("NETSEC_INVENTORY", "inventory.yaml"),
    )
