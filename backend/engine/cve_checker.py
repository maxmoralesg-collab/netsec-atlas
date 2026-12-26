"""Verificador de CVEs y de firmware pendiente.

Cruza (vendor, os_name, os_version) contra una base local de CVEs verificados contra la
API oficial de NVD 2.0 y contra la tabla de versiones recomendadas.

La base local tiene dos fuentes:

* la **semilla** (`data/cve_seed.json`), curada y revalidada a mano contra NVD;
* la **cache de NVD** (tabla `cve_cache` de la base SQLite), alimentada por
  `refresh_from_nvd` con entradas COMPLETAS: producto, rangos de version, CVSS, la
  version corregida y si el CVE esta en el catalogo KEV de CISA.

La cache se relee al arrancar, de modo que un escaneo sin red produce las mismas
alertas que con la cache completa. El conector NVD en vivo es opcional: si falla, el
chequeo degrada a la base local sin bloquear el escaneo.

Limite de la API 2.0 de NVD: 5 peticiones por 30 s sin clave y 50 por 30 s con clave,
con una pausa minima de 6 s entre peticiones. Ante un 429 se espera y se reintenta una
sola vez; si vuelve a fallar se salta ese CVE y el escaneo continua.
"""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable, Iterable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..core.versioning import version_below, version_in_ranges
from ..db.storage import Storage
from ..models.schemas import CVEAlert, Device, Severity

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SEED = PROJECT_ROOT / "data" / "cve_seed.json"
DEFAULT_ADVISORIES = PROJECT_ROOT / "data" / "advisories.json"
DEFAULT_RAW_DIR = PROJECT_ROOT / "data" / "nvd_raw"

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# Ventana y pausa minima entre peticiones segun el limite publicado de la API 2.0.
NVD_WINDOW = 30.0
NVD_MIN_INTERVAL = 6.0
NVD_REQUESTS_NO_KEY = 5
NVD_REQUESTS_WITH_KEY = 50
# Espera maxima que se respeta ante un 429 (nunca mas de un minuto).
NVD_MAX_RETRY_WAIT = 60.0

# os_name normalizado -> (vendor, producto, familia de comparacion)
PLATFORMS: dict[str, tuple[str, str, str]] = {
    "fortios": ("fortinet", "fortios", "semver"),
    "routeros": ("mikrotik", "routeros", "semver"),
    "ios-xe": ("cisco", "ios-xe", "semver"),
    "ios": ("cisco", "ios", "semver"),
    "aos-cx": ("aruba", "aos-cx", "semver"),
    "vrp": ("huawei", "vrp", "vrp"),
}

# Del CPE de NVD al nombre de producto que usa la plataforma.
CPE_VENDOR_ALIASES: dict[str, str] = {
    "fortinet": "fortinet",
    "cisco": "cisco",
    "mikrotik": "mikrotik",
    "huawei": "huawei",
    "arubanetworks": "aruba",
    "aruba": "aruba",
    "paloaltonetworks": "paloalto",
}

CPE_PRODUCT_ALIASES: dict[str, str] = {
    "fortios": "fortios",
    "fortimanager": "fortimanager",
    "fortiproxy": "fortiproxy",
    "routeros": "routeros",
    "ios": "ios",
    "ios_xe": "ios-xe",
    "ios-xe": "ios-xe",
    "ios_xr": "ios-xr",
    "aos-cx": "aos-cx",
    "aos_cx": "aos-cx",
    "aos-cx_firmware": "aos-cx",
    # Huawei indexa cada familia de VRP con su propio CPE de firmware.
    "ne40e_firmware": "vrp",
    "cx600_firmware": "vrp",
    "ne5000e_firmware": "vrp",
    "s5700_firmware": "vrp",
    "s6720_firmware": "vrp",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class NvdError(RuntimeError):
    """Fallo al hablar con la API 2.0 de NVD."""

    def __init__(self, message: str, status_code: int = 0) -> None:
        super().__init__(message)
        self.status_code = status_code


class NvdRateLimitedError(NvdError):
    """NVD respondio 429: hay que esperar antes de volver a preguntar."""

    def __init__(self, message: str = "NVD devolvio 429", retry_after: float = 0.0) -> None:
        super().__init__(message, status_code=429)
        self.retry_after = retry_after


class NvdUnavailableError(NvdError):
    """NVD no respondio o respondio con un error que no es de limite."""


class NvdRateLimiter:
    """Controla el ritmo de las peticiones a la API 2.0 de NVD.

    Sin clave: 5 peticiones por cada 30 s. Con clave: 50 por cada 30 s. En los dos
    casos la pausa entre peticiones es de 6 s como minimo. La espera es inyectable
    (`sleep` y `clock`) para que las pruebas no tarden.
    """

    def __init__(
        self,
        api_key: str = "",
        window: float = NVD_WINDOW,
        min_interval: float = NVD_MIN_INTERVAL,
        max_requests: int | None = None,
        sleep: Callable[[float], None] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.api_key = api_key
        self.window = window
        self.min_interval = min_interval
        self.max_requests = (
            max_requests
            if max_requests is not None
            else (NVD_REQUESTS_WITH_KEY if api_key else NVD_REQUESTS_NO_KEY)
        )
        self._sleep: Callable[[float], None] = sleep if sleep is not None else time.sleep
        self._clock: Callable[[], float] = clock if clock is not None else time.monotonic
        self._stamps: list[float] = []

    def sleep(self, seconds: float) -> None:
        """Espera usando la funcion de espera inyectada (para reintentos)."""
        if seconds > 0:
            self._sleep(seconds)

    @property
    def requests(self) -> int:
        """Peticiones registradas dentro de la ventana actual."""
        self._prune(self._clock())
        return len(self._stamps)

    def _prune(self, now: float) -> None:
        self._stamps = [stamp for stamp in self._stamps if now - stamp < self.window]

    def wait(self) -> float:
        """Espera lo que exija el limite y registra la peticion.

        Devuelve los segundos esperados (0 si no hacia falta esperar).
        """
        now = self._clock()
        self._prune(now)
        espera = 0.0
        if self._stamps:
            transcurrido = now - self._stamps[-1]
            if transcurrido < self.min_interval:
                espera = self.min_interval - transcurrido
        if len(self._stamps) >= self.max_requests:
            borde = self._stamps[0] + self.window - now
            if borde > espera:
                espera = borde
        if espera > 0:
            self._sleep(espera)
            # El reloj virtual avanza lo esperado aunque el reloj real no avance.
            now = max(self._clock(), now + espera)
            self._prune(now)
        self._stamps.append(now)
        return espera


class CveChecker:
    """Cruza las versiones de los equipos contra la base local de CVEs.

    La base local es la semilla mas la cache de NVD persistida en `cve_cache`. Las
    entradas de la cache se releen al construir el verificador, de modo que un
    arranque sin red sigue produciendo las mismas alertas.
    """

    def __init__(
        self,
        seed_path: str | Path | None = None,
        advisories_path: str | Path | None = None,
        storage: Storage | None = None,
        db_path: str | Path | None = None,
        api_key: str = "",
        sleeper: Callable[[float], None] | None = None,
        clock: Callable[[], float] | None = None,
        http_get: Callable[[dict[str, str]], dict] | None = None,
        kev_ids: Iterable[str] | None = None,
        raw_dir: str | Path | None = None,
        use_cache: bool = True,
    ) -> None:
        self.seed_path = Path(seed_path) if seed_path else DEFAULT_SEED
        self.advisories_path = (
            Path(advisories_path) if advisories_path else DEFAULT_ADVISORIES
        )
        self.raw_dir = Path(raw_dir) if raw_dir else DEFAULT_RAW_DIR
        self.api_key = api_key
        self.timeout = 30
        self._sleep: Callable[[float], None] = (
            sleeper if sleeper is not None else time.sleep
        )
        self._clock: Callable[[], float] = clock if clock is not None else time.monotonic
        self._http_get: Callable[[dict[str, str]], dict] = (
            http_get if http_get is not None else self._default_http_get
        )
        self._kev_ids: set[str] | None = set(kev_ids) if kev_ids is not None else None
        self._db_path = Path(db_path) if db_path else None
        self._storage_resolved = False
        self.storage = storage
        # Solo se cierra el almacen que abrio el propio verificador.
        self._owns_storage = False

        self.seed = self._load_seed(self.seed_path)
        self.advisories = self._load_advisories(self.advisories_path)
        self.source = "seed"
        self._cache_entries: list[dict] = []
        self.entries: list[dict] = list(self.seed)
        if use_cache:
            self.load_cache()

    # ------------------------------------------------------------------
    @staticmethod
    def _load_seed(path: Path) -> list[dict]:
        """Carga la semilla de CVEs (lista de entradas)."""
        if not path.exists():
            return []
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        if isinstance(data, dict):
            return list(data.get("entries", []))
        return list(data)

    @staticmethod
    def _load_advisories(path: Path) -> dict:
        """Carga la tabla de versiones recomendadas (mapa por plataforma)."""
        if not path.exists():
            return {}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
        if isinstance(data, dict):
            return data
        return {}

    # ------------------------------------------------------------------
    def _resolve_storage(self) -> Storage | None:
        """Devuelve el almacen de la cache, abriendolo la primera vez que hace falta."""
        if self.storage is not None:
            return self.storage
        if self._storage_resolved:
            return None
        self._storage_resolved = True
        path = self._db_path
        if path is None:
            try:
                from ..core.config import get_settings

                path = Path(get_settings().db_path)
            except Exception:  # pragma: no cover - depende de la configuracion
                return None
        if not path.exists():
            return None
        try:
            self.storage = Storage(str(path))
            self._owns_storage = True
        except Exception as exc:  # pragma: no cover - depende del almacenamiento
            logger.warning("no se pudo abrir la base para la cache de CVEs: %s", exc)
            self.storage = None
        return self.storage

    def _release_storage(self) -> None:
        """Cierra el almacen abierto por el verificador.

        Uno recibido del exterior sigue siendo del llamante: no se toca. La conexion
        se cierra en cuanto se ha leido o escrito la cache para no dejar Handles
        abiertos en un servidor que escanea sin parar.
        """
        if self.storage is not None and self._owns_storage:
            self.storage.close()
            self.storage = None
            self._storage_resolved = False
            self._owns_storage = False

    def close(self) -> None:
        """Libera la conexion con la base de la cache."""
        self._release_storage()

    def load_cache(self) -> list[dict]:
        """Relee la cache de NVD y la mezcla con la semilla.

        Devuelve las entradas de la cache. La cache manda sobre la semilla para los
        CVE que aparecen en las dos (es el dato vivo de NVD); el resto de la cache se
        anade al final.
        """
        storage = self._resolve_storage()
        if storage is None:
            self._cache_entries = []
            self.entries = self._merge_entries()
            return []
        try:
            rows = storage.cached_cves()
        except Exception as exc:  # pragma: no cover - depende del almacenamiento
            logger.warning("no se pudo leer la cache de CVEs: %s", exc)
            rows = []
        finally:
            self._release_storage()
        self._cache_entries = [_normalize_cache_entry(row) for row in rows]
        self.entries = self._merge_entries()
        return self._cache_entries

    def _merge_entries(self) -> list[dict]:
        """Semilla y cache en una sola lista, sin duplicar CVE."""
        merged: dict[str, dict] = {}
        for entry in self.seed:
            cve_id = str(entry.get("cve_id", ""))
            if cve_id:
                merged.setdefault(cve_id, entry)
        for entry in self._cache_entries:
            cve_id = str(entry.get("cve_id", ""))
            if cve_id:
                merged[cve_id] = entry
        return list(merged.values())

    def cached_entries(
        self,
        product: str | None = None,
        known_exploited: bool | None = None,
    ) -> list[dict]:
        """Entradas de la cache filtradas por producto y por pertenencia al KEV."""
        entries = self._cache_entries or self.load_cache()
        return [
            entry
            for entry in entries
            if _matches_filter(entry, product=product, known_exploited=known_exploited)
        ]

    # ------------------------------------------------------------------
    def platform_of(self, device: Device) -> tuple[str, str, str] | None:
        key = (device.os_name or "").strip().lower()
        return PLATFORMS.get(key)

    def check(self, device: Device) -> list[CVEAlert]:
        """Devuelve las alertas de CVE y de firmware pendientes para un equipo."""
        alerts: list[CVEAlert] = []
        platform = self.platform_of(device)
        if not platform:
            return alerts
        vendor, product, family = platform
        version = device.os_version or ""

        for entry in self.entries:
            if not entry.get("verified", True):
                continue
            if entry.get("vendor") != vendor or entry.get("product") != product:
                continue
            ranges = entry.get("affected_ranges") or []
            matched = _matching_range(version, ranges, family)
            if matched is None:
                continue
            alerts.append(self._alert_from_entry(entry, device, version, matched))

        advisory = self.advisories.get(product)
        if advisory:
            recommended = advisory.get("recommended_version", "")
            if recommended and version and version_below(version, recommended, family):
                alerts.append(
                    CVEAlert(
                        cve_id=f"UPDATE-{product.upper()}",
                        devices=[device.id],
                        vendor=vendor,
                        product=product,
                        severity=Severity.MEDIUM,
                        cvss=None,
                        affected_version=version,
                        fixed_version=recommended,
                        known_exploited=False,
                        summary=(
                            f"Firmware {version} anterior al recomendado {recommended} "
                            f"({advisory.get('summary', 'actualizacion advised')})."
                        ),
                        url=advisory.get("url", ""),
                        source="advisory",
                        detected_at=_now(),
                    )
                )
        return alerts

    def _alert_from_entry(
        self, entry: dict, device: Device, version: str, matched: dict
    ) -> CVEAlert:
        cvss = entry.get("cvss")
        known_exploited = bool(entry.get("known_exploited"))
        severity = severity_for(cvss, known_exploited)
        summary = entry.get("summary", "")
        if known_exploited:
            summary = (
                f"{summary} (explotacion activa segun el catalogo KEV de CISA)".strip()
            )
        return CVEAlert(
            cve_id=entry.get("cve_id", ""),
            devices=[device.id],
            vendor=entry.get("vendor", ""),
            product=entry.get("product", ""),
            severity=severity,
            cvss=cvss,
            affected_version=version,
            fixed_version=matched.get("fixed_exclusive")
            or matched.get("fixed_inclusive")
            or entry.get("fixed_version", ""),
            known_exploited=known_exploited,
            summary=summary,
            url=entry.get("url", ""),
            source=entry.get("source", "seed"),
            detected_at=_now(),
        )

    # ------------------------------------------------------------------
    def kev_catalog(self) -> set[str]:
        """CVE con explotacion activa segun el catalogo KEV de CISA."""
        if self._kev_ids is None:
            try:
                self._kev_ids = self._fetch_kev()
            except Exception as exc:  # pragma: no cover - depende de la red
                logger.warning("no se pudo leer el catalogo KEV: %s", exc)
                self._kev_ids = set()
        return self._kev_ids

    def _fetch_kev(self) -> set[str]:
        import httpx

        with httpx.Client(timeout=60, follow_redirects=True) as client:
            response = client.get(KEV_URL)
            response.raise_for_status()
            payload = response.json()
        return {
            str(item.get("cveID", ""))
            for item in payload.get("vulnerabilities", [])
            if item.get("cveID")
        }

    def _default_http_get(self, params: dict[str, str]) -> dict:
        """GET contra la API 2.0 de NVD. Solo lectura."""
        import httpx

        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["apiKey"] = self.api_key
        try:
            with httpx.Client(
                timeout=self.timeout, headers=headers, follow_redirects=True
            ) as client:
                response = client.get(NVD_URL, params=params)
        except httpx.HTTPError as exc:
            raise NvdUnavailableError(f"error de red: {exc}") from exc
        if response.status_code == 429:
            raise NvdRateLimitedError(
                retry_after=_retry_after_seconds(response.headers.get("retry-after"))
            )
        if response.status_code >= 400:
            raise NvdUnavailableError(
                f"NVD respondio {response.status_code}", response.status_code
            )
        try:
            return dict(response.json())
        except ValueError as exc:
            raise NvdUnavailableError(f"respuesta ilegible: {exc}") from exc

    def _download(self, cve_id: str, limiter: NvdRateLimiter) -> dict | None:
        """Descarga un CVE respetando el limite. Devuelve None si no se pudo."""
        for intento in (1, 2):
            limiter.wait()
            try:
                payload = self._http_get({"cveId": cve_id})
            except NvdRateLimitedError as exc:
                if intento == 1:
                    espera = exc.retry_after or NVD_MIN_INTERVAL
                    self._sleep(min(espera, NVD_MAX_RETRY_WAIT))
                    continue
                logger.warning("%s: NVD sigue limitando, se omite el CVE", cve_id)
                return None
            except NvdError as exc:
                logger.warning("%s: no se pudo descargar de NVD: %s", cve_id, exc)
                return None
            if not isinstance(payload, dict):
                logger.warning("%s: respuesta inesperada de NVD", cve_id)
                return None
            return payload
        return None

    def save_raw_response(
        self, cve_id: str, payload: dict, raw_dir: str | Path | None = None
    ) -> Path:
        """Guarda la respuesta cruda de NVD para poder revalidar sin red."""
        target = Path(raw_dir) if raw_dir else self.raw_dir
        target.mkdir(parents=True, exist_ok=True)
        path = target / f"{cve_id}.json"
        path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        return path

    def _target_cve_ids(self, cve_ids: Iterable[str] | None) -> list[str]:
        if cve_ids is not None:
            return [str(cve) for cve in cve_ids if cve]
        objetivo = [
            str(entry.get("cve_id", "")) for entry in self.seed if entry.get("cve_id")
        ]
        objetivo += [
            str(entry.get("cve_id", ""))
            for entry in self._cache_entries
            if entry.get("cve_id")
        ]
        return list(dict.fromkeys(objetivo))

    def refresh_from_nvd(
        self,
        api_key: str = "",
        timeout: int = 30,
        cve_ids: Iterable[str] | None = None,
        product: str | None = None,
        known_exploited_only: bool = False,
        raw_dir: str | Path | None = None,
    ) -> int:
        """Actualiza la cache de NVD. Devuelve el numero de entradas obtenidas.

        Respeta el limite de la API 2.0 (5 peticiones por 30 s sin clave, 50 con
        clave, pausa minima de 6 s) y reintenta una sola vez ante un 429. Un CVE que
        no se puede descargar se omite: el escaneo nunca se tumba por la red.
        """
        if api_key:
            self.api_key = api_key
        self.timeout = timeout
        objetivo = self._target_cve_ids(cve_ids)
        if not objetivo:
            return 0
        kev = self.kev_catalog()
        if known_exploited_only:
            objetivo = [cve_id for cve_id in objetivo if cve_id in kev]
        limiter = NvdRateLimiter(
            api_key=self.api_key, sleep=self._sleep, clock=self._clock
        )
        entries: list[dict] = []
        for cve_id in objetivo:
            payload = self._download(cve_id, limiter)
            if payload is None:
                continue
            self.save_raw_response(cve_id, payload, raw_dir)
            cve = _first_cve(payload)
            if not cve:
                logger.warning("%s: NVD no devolvio el registro", cve_id)
                continue
            entries.extend(parse_cve_entries(cve, kev, product))
        if not entries:
            return 0
        storage = self._resolve_storage()
        if storage is not None:
            storage.cache_cves(entries)
            self.load_cache()
        else:
            self._cache_entries = entries
            self.entries = self._merge_entries()
        self.source = "nvd"
        return len(entries)


# ----------------------------------------------------------------------
def _matches_filter(
    entry: Mapping[str, Any],
    product: str | None = None,
    known_exploited: bool | None = None,
) -> bool:
    """Filtra entradas por producto y por pertenencia al catalogo KEV."""
    if product:
        if str(entry.get("product", "")).lower() != product.lower():
            return False
    if known_exploited is not None:
        if bool(entry.get("known_exploited")) != bool(known_exploited):
            return False
    return True


def _normalize_cache_entry(item: Mapping[str, Any]) -> dict:
    """Normaliza una fila de `cve_cache` a una entrada completa.

    La tabla no tiene columna para `fixed_version` ni para `source`: el primero se
    deriva de los rangos (misma regla que el sembrador) y el segundo es siempre
    `nvd`, porque la cache solo guarda descargas de NVD.
    """
    ranges = list(item.get("affected_ranges") or [])
    return {
        "cve_id": str(item.get("cve_id", "")),
        "vendor": str(item.get("vendor", "")),
        "product": str(item.get("product", "")),
        "cvss": item.get("cvss"),
        "severity": str(item.get("severity", "")),
        "affected_ranges": ranges,
        "fixed_version": derive_fixed_version(ranges),
        "known_exploited": bool(item.get("known_exploited")),
        "summary": str(item.get("summary", "")),
        "url": str(item.get("url", "")),
        "source": "nvd",
        "fetched_at": str(item.get("fetched_at", "")),
        "verified": True,
    }


def severity_for(cvss: float | None, known_exploited: bool = False) -> Severity:
    """Severidad de una entrada segun su CVSS y su pertenencia al KEV."""
    if known_exploited or (cvss is not None and cvss >= 9.0):
        return Severity.CRITICAL
    if cvss is not None and cvss >= 7.0:
        return Severity.HIGH
    if cvss is not None and cvss >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW


def derive_fixed_version(ranges: Iterable[Mapping[str, Any]]) -> str:
    """Primera version corregida declarada en los rangos afectados."""
    for entry in ranges or ():
        fixed = entry.get("fixed_exclusive") or entry.get("fixed_inclusive")
        if fixed:
            return str(fixed)
    return ""


def cpe_prefix(criteria: str) -> str:
    """Prefijo CPE de cinco componentes (parte, version, tipo, vendor, producto)."""
    return ":".join((criteria or "").split(":")[:5])


def extract_cvss(cve: dict) -> float | None:
    """Puntuacion CVSS base del CVE (v3.1, v3.0 o v2)."""
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if entries:
            try:
                return float(entries[0]["cvssData"]["baseScore"])
            except (KeyError, IndexError, TypeError, ValueError):
                continue
    return None


def extract_summary(cve: dict) -> str:
    """Descripcion en ingles del CVE."""
    for description in cve.get("descriptions", []):
        if description.get("lang") == "en":
            return str(description.get("value", ""))
    return ""


def extract_ranges(cve: dict, prefixes: Iterable[str] | None = None) -> list[dict]:
    """Rangos de version afectados segun las configuraciones de NVD.

    Cada rango sale de un `cpeMatch` vulnerable: `introduced` (version inicial),
    `fixed_exclusive` o `fixed_inclusive` (version corregida) y `exact` (version
    exacta). Si `prefixes` es None se aceptan todos los CPE del CVE.
    """
    ranges: list[dict] = []
    seen: set[str] = set()
    wanted = set(prefixes) if prefixes is not None else None
    for configuration in cve.get("configurations", []) or []:
        for node in configuration.get("nodes", []) or []:
            for cpe_match in node.get("cpeMatch", []) or []:
                criteria = cpe_match.get("criteria", "")
                if wanted is not None and cpe_prefix(criteria) not in wanted:
                    continue
                if not cpe_match.get("vulnerable", True):
                    continue
                introduced = cpe_match.get("versionStartIncluding")
                fixed_exclusive = cpe_match.get("versionEndExcluding")
                fixed_inclusive = cpe_match.get("versionEndIncluding")
                parts = criteria.split(":")
                version = parts[5] if len(parts) > 5 else ""
                if introduced or fixed_exclusive or fixed_inclusive:
                    entry: dict[str, str] = {}
                    if introduced:
                        entry["introduced"] = introduced
                    if fixed_exclusive:
                        entry["fixed_exclusive"] = fixed_exclusive
                    if fixed_inclusive:
                        entry["fixed_inclusive"] = fixed_inclusive
                elif version and version not in ("*", "-"):
                    entry = {"exact": version}
                else:
                    continue
                key = json.dumps(entry, sort_keys=True)
                if key in seen:
                    continue
                seen.add(key)
                ranges.append(entry)
    return ranges


def _group_prefixes(cve: dict) -> dict[tuple[str, str], set[str]]:
    """Agrupa los CPE vulnerables del CVE por (vendor, producto) de la plataforma."""
    groups: dict[tuple[str, str], set[str]] = {}
    for configuration in cve.get("configurations", []) or []:
        for node in configuration.get("nodes", []) or []:
            for cpe_match in node.get("cpeMatch", []) or []:
                if not cpe_match.get("vulnerable", True):
                    continue
                prefix = cpe_prefix(cpe_match.get("criteria", ""))
                parts = prefix.split(":")
                if len(parts) < 5:
                    continue
                vendor = CPE_VENDOR_ALIASES.get(parts[3])
                product = CPE_PRODUCT_ALIASES.get(parts[4])
                if not vendor or not product:
                    continue
                groups.setdefault((vendor, product), set()).add(prefix)
    return groups


def parse_cve_entries(
    cve: dict,
    kev_ids: Iterable[str] | None = None,
    product: str | None = None,
) -> list[dict]:
    """Convierte un CVE crudo de NVD en entradas de cache completas.

    Se agrupan los rangos por producto (CPE) y cada entrada lleva producto, rangos,
    CVSS, version corregida y si el CVE esta en el catalogo KEV de CISA.
    """
    kev = set(kev_ids or ())
    cve_id = str(cve.get("id", ""))
    cvss = extract_cvss(cve)
    summary = extract_summary(cve)
    entries: list[dict] = []
    for (vendor, prod), prefixes in sorted(_group_prefixes(cve).items()):
        if product and prod.lower() != product.lower():
            continue
        ranges = extract_ranges(cve, sorted(prefixes))
        if not ranges:
            continue
        known_exploited = cve_id in kev
        entries.append(
            {
                "cve_id": cve_id,
                "vendor": vendor,
                "product": prod,
                "cvss": cvss,
                "affected_ranges": ranges,
                "fixed_version": derive_fixed_version(ranges),
                "known_exploited": known_exploited,
                "summary": summary,
                "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                "severity": severity_for(cvss, known_exploited).value,
                "source": "nvd",
                "verified": True,
            }
        )
    return entries


def _first_cve(payload: Mapping[str, Any]) -> dict:
    """Primer CVE de una respuesta de la API 2.0 de NVD."""
    vulnerabilities = payload.get("vulnerabilities") or []
    for vulnerability in vulnerabilities:
        cve = vulnerability.get("cve")
        if isinstance(cve, dict):
            return cve
    return {}


def _retry_after_seconds(value: str | None) -> float:
    """Segundos indicados por la cabecera Retry-After (0 si no la hay)."""
    if not value:
        return 0.0
    try:
        return max(0.0, float(value))
    except (TypeError, ValueError):
        return 0.0


def _matching_range(version: str, ranges: list[dict], family: str) -> dict | None:
    """Devuelve el rango que contiene la version, o None si no aplica."""
    for entry in ranges or []:
        if version_in_ranges(version, [entry], family):
            return entry
    return None
