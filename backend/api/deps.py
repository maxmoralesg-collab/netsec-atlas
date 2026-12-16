"""Estado de la aplicacion y dependencias compartidas."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from ..core.config import get_settings
from ..db.storage import Storage
from ..engine.scanner import Scanner


class AppState:
    """Estado global: storage, scanner, ultimo grafo y lock de escaneo."""

    def __init__(self) -> None:
        self.settings = get_settings()
        self._storage: Storage | None = None
        self._scanner: Scanner | None = None
        self.graph = None
        self._scanner_result = None
        self.scan_lock = asyncio.Lock()
        self.last_scan_at: datetime | None = None
        self.last_scan_status: str = "idle"
        self.last_scan_errors: list[dict] = []

    @property
    def storage(self) -> Storage:
        if self._storage is None:
            self._storage = Storage(self.settings.db_path)
        return self._storage

    @property
    def scanner(self) -> Scanner:
        if self._scanner is None:
            self._scanner = Scanner(storage=self.storage)
        return self._scanner

    def _last_scan(self):
        return getattr(self, "_scanner_result", None)

    def scanner_snapshot_devices(self) -> list:
        """Equipos del ultimo escaneo (modelos Device completos)."""
        result = self._last_scan()
        return [snapshot.device for snapshot in result.snapshots] if result else []

    def interfaces_of(self, device_id: str) -> list:
        result = self._last_scan()
        if not result:
            return []
        for snapshot in result.snapshots:
            if snapshot.device.id == device_id:
                return snapshot.interfaces
        return []

    def neighbors_of(self, device_id: str) -> list:
        result = self._last_scan()
        if not result:
            return []
        for snapshot in result.snapshots:
            if snapshot.device.id == device_id:
                return snapshot.neighbors
        return []

    def config_of(self, device_id: str) -> str:
        result = self._last_scan()
        if not result:
            return ""
        for snapshot in result.snapshots:
            if snapshot.device.id == device_id:
                return snapshot.device.raw_config
        return ""

    def reset(self) -> None:
        """Reinicia el estado en memoria (usado por los tests)."""
        if self._storage is not None:
            self._storage.close()
        self._storage = None
        self._scanner = None
        self.graph = None
        self.last_scan_at = None
        self.last_scan_status = "idle"
        self.last_scan_errors = []


_state = AppState()


def get_state() -> AppState:
    return _state
