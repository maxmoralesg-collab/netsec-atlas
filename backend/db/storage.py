"""Persistencia de snapshots en SQLite.

Cada escaneo se guarda como un snapshot completo (equipos, interfaces, enlaces, configs
sanitizadas, hallazgos y alertas) para poder comparar dos escaneos y detectar config drift.

El esquema esta versionado con ``PRAGMA user_version``:

* v0: esquema base (``backend/db/schema.sql``), el que usan las bases ya desplegadas.
* v1: indices de consulta y columnas ``up`` / ``speed_mbps`` en la tabla ``links``.
* v2: columnas ``services`` e ``infrastructure`` en la tabla ``devices``.

Las migraciones se aplican al abrir la base dentro de una transaccion y precedidas de una
copia de seguridad, de modo que un despliegue existente nunca pierde datos.

Cada operacion abre su propia conexion: en WAL los lectores no esperan al escritor y las
escrituras toman el bloqueo con ``BEGIN IMMEDIATE`` mas ``busy_timeout``, de forma que
un guardado no bloquea las lecturas ni falla con "database is locked".
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from ..core.config import get_settings
from ..models.schemas import TopologyGraph

SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"

# Version del esquema que entiende este codigo.
SCHEMA_VERSION = 2

# Espera maxima (ms) cuando otra conexion tiene el bloqueo de escritura.
BUSY_TIMEOUT_MS = 10_000

# Tablas hijas de un snapshot: se borran en cascada junto con el snapshot.
SNAPSHOT_CHILD_TABLES: tuple[str, ...] = (
    "devices",
    "configs",
    "interfaces",
    "neighbors",
    "links",
    "firewall_policies",
    "findings",
    "cve_alerts",
)


@dataclass(frozen=True)
class Migration:
    """Un escalon del esquema, identified por ``PRAGMA user_version``."""

    version: int
    name: str
    indexes: tuple[str, ...] = ()
    columns: tuple[tuple[str, str, str], ...] = ()


# Migraciones ordenadas por version. La version 0 es el esquema base de schema.sql.
MIGRATIONS: tuple[Migration, ...] = (
    Migration(
        version=1,
        name="indices_de_consulta_y_columnas_de_links",
        indexes=(
            "CREATE INDEX IF NOT EXISTS idx_findings_snapshot_finding"
            " ON findings(snapshot_id, finding_id)",
            "CREATE INDEX IF NOT EXISTS idx_findings_snapshot_severity"
            " ON findings(snapshot_id, severity)",
            "CREATE INDEX IF NOT EXISTS idx_cve_alerts_snapshot"
            " ON cve_alerts(snapshot_id, severity)",
            "CREATE INDEX IF NOT EXISTS idx_cve_alerts_snapshot_cve"
            " ON cve_alerts(snapshot_id, cve_id)",
            "CREATE INDEX IF NOT EXISTS idx_neighbors_snapshot_device"
            " ON neighbors(snapshot_id, device_id)",
            "CREATE INDEX IF NOT EXISTS idx_firewall_policies_snapshot_device"
            " ON firewall_policies(snapshot_id, device_id)",
            "CREATE INDEX IF NOT EXISTS idx_links_snapshot_device"
            " ON links(snapshot_id, a_device_id)",
        ),
        columns=(
            ("links", "up", "ALTER TABLE links ADD COLUMN up INTEGER NOT NULL DEFAULT 1"),
            ("links", "speed_mbps", "ALTER TABLE links ADD COLUMN speed_mbps INTEGER"),
        ),
    ),
    Migration(
        version=2,
        name="servicios_e_infraestructura_por_equipo",
        columns=(
            ("devices", "services", "ALTER TABLE devices ADD COLUMN services TEXT DEFAULT '[]'"),
            (
                "devices",
                "infrastructure",
                "ALTER TABLE devices ADD COLUMN infrastructure TEXT DEFAULT '{}'",
            ),
        ),
    ),
)


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _as_bool(value: object) -> bool:
    """Convierte el entero de SQLite en booleano."""
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    try:
        return bool(int(str(value)))
    except (TypeError, ValueError):
        return False


def _as_int_list(value: str | None) -> list[int]:
    """Convierte "1,10,20" en [1, 10, 20]."""
    result: list[int] = []
    for part in (value or "").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            result.append(int(part))
        except ValueError:
            continue
    return result


def _as_str_list(value: str | None) -> list[str]:
    """Convierte "DEV1,DEV2" en ["DEV1", "DEV2"]."""
    return [part.strip() for part in (value or "").split(",") if part.strip()]


def _as_json_list(value: object) -> list:
    """Columna JSON que guarda una lista. Si no es valida, lista vacia."""
    if not value:
        return []
    try:
        datos = json.loads(str(value))
    except (TypeError, ValueError):
        return []
    return datos if isinstance(datos, list) else []


def _as_json_object(value: object) -> dict:
    """Columna JSON que guarda un objeto. Si no es valida, objeto vacio."""
    if not value:
        return {}
    try:
        datos = json.loads(str(value))
    except (TypeError, ValueError):
        return {}
    return datos if isinstance(datos, dict) else {}


class Storage:
    """Acceso a la base SQLite con migraciones versionadas y una conexion por operacion."""

    def __init__(self, db_path: str, retention: int | None = None) -> None:
        self.db_path = db_path
        self._retention_override = retention
        self._lock = threading.Lock()
        self._memory_conn: sqlite3.Connection | None = None
        if db_path == ":memory:":
            # Cada conexion a ":memory:" es una base distinta: se mantiene una sola abierta.
            self._memory_conn = self._connect()
        else:
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self.init_schema()

    # ------------------------------------------------------------ esquema
    def init_schema(self) -> None:
        """Crea el esquema base y aplica las migraciones pendientes (idempotente)."""
        conn = self._acquire()
        try:
            self._ensure_wal(conn)
            version = self._user_version(conn)
            if version > SCHEMA_VERSION:
                raise RuntimeError(
                    f"La base de datos usa el esquema v{version} y este codigo solo "
                    f"soporta hasta v{SCHEMA_VERSION}."
                )
            if version == 0:
                # El esquema base se crea con IF NOT EXISTS: una base ya existente no se toca.
                conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
            for migration in MIGRATIONS:
                if migration.version <= version:
                    continue
                self._backup_before_migration(conn, version)
                self._apply_migration(conn, migration)
        finally:
            self._release(conn)

    def schema_version(self) -> int:
        """Version del esquema guardada en ``PRAGMA user_version``."""
        with self._read() as conn:
            return self._user_version(conn)

    def _user_version(self, conn: sqlite3.Connection) -> int:
        row = conn.execute("PRAGMA user_version").fetchone()
        return int(row[0]) if row else 0

    def _ensure_wal(self, conn: sqlite3.Connection) -> None:
        if self.db_path == ":memory:":
            return
        # El modo WAL ya esta activo o la base esta bloqueada: se sigue igual.
        with suppress(sqlite3.Error):
            conn.execute("PRAGMA journal_mode=WAL")

    def _apply_migration(self, conn: sqlite3.Connection, migration: Migration) -> None:
        """Aplica una migracion dentro de una transaccion: o sale entera, o no cambia nada."""
        conn.execute("BEGIN IMMEDIATE")
        try:
            for statement in migration.indexes:
                conn.execute(statement)
            for table, column, statement in migration.columns:
                if not self._has_column(conn, table, column):
                    conn.execute(statement)
            conn.execute(f"PRAGMA user_version = {int(migration.version)}")
            conn.execute("COMMIT")
        except BaseException:
            self._rollback(conn)
            raise

    def _has_column(self, conn: sqlite3.Connection, table: str, column: str) -> bool:
        rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
        return any(row["name"] == column for row in rows)

    def _backup_before_migration(self, conn: sqlite3.Connection, version: int) -> None:
        """Copia la base antes de migrarla: una migracion fallida se puede revertir a mano."""
        if self.db_path == ":memory:" or not self._has_rows(conn, "snapshots"):
            return
        destino = Path(f"{self.db_path}.v{version}.bak")
        destino.parent.mkdir(parents=True, exist_ok=True)
        copia = sqlite3.connect(str(destino))
        try:
            conn.backup(copia)
        finally:
            copia.close()

    def _has_rows(self, conn: sqlite3.Connection, table: str) -> bool:
        row = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
        ).fetchone()
        if not row:
            return False
        count = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
        return bool(count and int(count[0]) > 0)

    # --------------------------------------------------------- conexiones
    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            self.db_path, timeout=BUSY_TIMEOUT_MS / 1000, isolation_level=None
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_MS}")
        return conn

    def _acquire(self) -> sqlite3.Connection:
        if self._memory_conn is not None:
            self._lock.acquire()
            return self._memory_conn
        return self._connect()

    def _release(self, conn: sqlite3.Connection) -> None:
        if self._memory_conn is not None:
            self._lock.release()
            return
        conn.close()

    @contextmanager
    def _read(self) -> Iterator[sqlite3.Connection]:
        conn = self._acquire()
        try:
            yield conn
        finally:
            self._release(conn)

    @contextmanager
    def _write(self) -> Iterator[sqlite3.Connection]:
        conn = self._acquire()
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                self._rollback(conn)
                raise
            else:
                conn.execute("COMMIT")
        finally:
            self._release(conn)

    @staticmethod
    def _rollback(conn: sqlite3.Connection) -> None:
        with suppress(sqlite3.Error):
            conn.execute("ROLLBACK")

    def close(self) -> None:
        """Cierra los recursos abiertos. Las conexiones por operacion se cierran solas."""
        if self._memory_conn is not None:
            self._memory_conn.close()
            self._memory_conn = None

    # ------------------------------------------------------------ escritura
    def save_snapshot(
        self,
        graph: TopologyGraph,
        mode: str = "mock_lab",
        status: str = "ok",
        devices: list | None = None,
        interfaces: dict | None = None,
        neighbors: dict | None = None,
        policies: dict | None = None,
        configs: dict | None = None,
        note: str = "",
    ) -> int:
        """Persiste un snapshot completo y devuelve su identificador.

        Al terminar aplica la politica de retencion: solo quedan los ultimos
        ``snapshot_retention`` snapshots.
        """
        with self._write() as conn:
            cursor = conn.execute(
                "INSERT INTO snapshots (started_at, finished_at, mode, status, device_count,"
                " link_count, finding_count, note) VALUES (?,?,?,?,?,?,?,?)",
                (
                    _now(),
                    _now(),
                    mode,
                    status,
                    len(graph.nodes),
                    len(graph.edges),
                    len(graph.findings),
                    note,
                ),
            )
            lastrowid = cursor.lastrowid
            if lastrowid is None:  # pragma: no cover - defensivo
                raise RuntimeError("No se pudo guardar el snapshot en la base.")
            snapshot_id = int(lastrowid)
            self._save_devices(conn, snapshot_id, devices or [])
            self._save_interfaces(conn, snapshot_id, interfaces or {})
            self._save_neighbors(conn, snapshot_id, neighbors or {})
            self._save_links(conn, snapshot_id, graph.edges)
            self._save_policies(conn, snapshot_id, policies or {})
            self._save_configs(conn, snapshot_id, configs or {})
            self._save_findings(conn, snapshot_id, graph.findings)
            self._save_cve_alerts(conn, snapshot_id, graph.cve_alerts)
            self._purge(conn, self._retention())
        return snapshot_id

    def _save_devices(self, conn: sqlite3.Connection, snapshot_id: int, devices: list) -> None:
        for device in devices:
            # Los servicios y la infraestructura se guardan como JSON: son datos
            # declarativos del inventario, no columnas de la base.
            servicios = json.dumps(
                [servicio.model_dump(mode="json") for servicio in device.services],
                ensure_ascii=False,
            )
            infraestructura = json.dumps(
                device.infrastructure.model_dump(mode="json"), ensure_ascii=False
            )
            conn.execute(
                "INSERT OR REPLACE INTO devices (snapshot_id, device_id, hostname, vendor, model,"
                " os_name, os_version, role, mgmt_ip, site, serial, status, error_kind,"
                " services, infrastructure)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    snapshot_id,
                    device.id,
                    device.hostname,
                    device.vendor.value,
                    device.model,
                    device.os_name,
                    device.os_version,
                    device.role.value,
                    device.mgmt_ip,
                    device.site,
                    device.serial,
                    device.status,
                    device.error_kind,
                    servicios,
                    infraestructura,
                ),
            )

    def _save_interfaces(self, conn: sqlite3.Connection, snapshot_id: int, interfaces: dict) -> None:
        for device_id, items in interfaces.items():
            for interface in items:
                conn.execute(
                    "INSERT OR REPLACE INTO interfaces (snapshot_id, device_id, name, mode,"
                    " native_vlan, allowed_vlans, speed_mbps, duplex, mtu, ip_address, prefix_len,"
                    " bpdu_guard, loop_protect, stp_mode, stp_priority)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        snapshot_id,
                        device_id,
                        interface.name,
                        interface.mode.value,
                        interface.native_vlan,
                        ",".join(str(v) for v in interface.allowed_vlans),
                        interface.speed_mbps,
                        interface.duplex,
                        interface.mtu,
                        interface.ip_address,
                        interface.prefix_len,
                        int(interface.bpdu_guard),
                        int(interface.loop_protect),
                        interface.stp_mode,
                        interface.stp_priority,
                    ),
                )

    def _save_neighbors(self, conn: sqlite3.Connection, snapshot_id: int, neighbors: dict) -> None:
        for device_id, items in neighbors.items():
            for neighbor in items:
                conn.execute(
                    "INSERT INTO neighbors (snapshot_id, device_id, local_interface, remote_hostname,"
                    " remote_ip, remote_interface, protocol) VALUES (?,?,?,?,?,?,?)",
                    (
                        snapshot_id,
                        device_id,
                        neighbor.local_interface,
                        neighbor.remote_hostname,
                        neighbor.remote_ip,
                        neighbor.remote_interface,
                        neighbor.protocol.value,
                    ),
                )

    def _save_links(self, conn: sqlite3.Connection, snapshot_id: int, links: list) -> None:
        for link in links:
            conn.execute(
                "INSERT OR REPLACE INTO links (snapshot_id, link_id, a_device_id, a_interface,"
                " b_device_id, b_interface, layer, discovery_protocol, up, speed_mbps, mtu_a, mtu_b,"
                " vlan_native_a, vlan_native_b, subnet_a, subnet_b, notes)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    snapshot_id,
                    link.id,
                    link.a_device_id,
                    link.a_interface,
                    link.b_device_id,
                    link.b_interface,
                    link.layer.value,
                    link.discovery_protocol,
                    int(bool(link.up)),
                    link.speed_mbps,
                    link.mtu_a,
                    link.mtu_b,
                    link.vlan_native_a,
                    link.vlan_native_b,
                    link.subnet_a,
                    link.subnet_b,
                    link.notes,
                ),
            )

    def _save_policies(self, conn: sqlite3.Connection, snapshot_id: int, policies: dict) -> None:
        for device_id, items in policies.items():
            for policy in items:
                conn.execute(
                    "INSERT INTO firewall_policies (snapshot_id, device_id, policy_id, name, src, dst,"
                    " action, service, schedule, utm_enabled, ips_enabled, log_enabled, nat)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        snapshot_id,
                        device_id,
                        policy.policy_id,
                        policy.name,
                        policy.src,
                        policy.dst,
                        policy.action,
                        policy.service,
                        policy.schedule,
                        int(policy.utm_enabled),
                        int(policy.ips_enabled),
                        int(policy.log_enabled),
                        int(policy.nat),
                    ),
                )

    def _save_configs(self, conn: sqlite3.Connection, snapshot_id: int, configs: dict) -> None:
        for device_id, content in configs.items():
            data = content or ""
            digest = hashlib.sha256(data.encode("utf-8")).hexdigest()
            conn.execute(
                "INSERT OR REPLACE INTO configs (snapshot_id, device_id, sha256, line_count, content)"
                " VALUES (?,?,?,?,?)",
                (snapshot_id, device_id, digest, len(data.splitlines()), data),
            )

    def _save_findings(self, conn: sqlite3.Connection, snapshot_id: int, findings: list) -> None:
        for finding in findings:
            conn.execute(
                "INSERT OR REPLACE INTO findings (snapshot_id, finding_id, category, severity, title,"
                " description, devices, link_id, evidence, remediation, reference, detected_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    snapshot_id,
                    finding.id,
                    finding.category.value,
                    finding.severity.value,
                    finding.title,
                    finding.description,
                    ",".join(finding.devices),
                    finding.link_id or "",
                    json.dumps(finding.evidence_cli, ensure_ascii=False),
                    finding.remediation,
                    finding.reference,
                    finding.detected_at,
                ),
            )

    def _save_cve_alerts(self, conn: sqlite3.Connection, snapshot_id: int, alerts: list) -> None:
        for alert in alerts:
            conn.execute(
                "INSERT INTO cve_alerts (snapshot_id, cve_id, device_id, vendor, product, severity, cvss,"
                " affected_version, fixed_version, known_exploited, summary, url, source, detected_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    snapshot_id,
                    alert.cve_id,
                    ",".join(alert.devices) if hasattr(alert, "devices") else "",
                    alert.vendor,
                    alert.product,
                    alert.severity.value,
                    alert.cvss,
                    alert.affected_version,
                    alert.fixed_version,
                    int(alert.known_exploited),
                    alert.summary,
                    alert.url,
                    alert.source,
                    alert.detected_at,
                ),
            )

    # ------------------------------------------------------------- retencion
    def _retention(self) -> int:
        if self._retention_override is not None:
            return max(0, int(self._retention_override))
        return max(0, int(get_settings().snapshot_retention))

    def purge_snapshots(self, keep: int = 50) -> int:
        """Deja los ``keep`` snapshots mas recientes y borra el resto en cascada.

        Devuelve cuantos snapshots se han borrado. No deja filas huerfanas: cada tabla
        hija se limpia antes de borrar el snapshot.
        """
        with self._write() as conn:
            return self._purge(conn, max(0, int(keep)))

    def _purge(self, conn: sqlite3.Connection, keep: int) -> int:
        rows = conn.execute("SELECT id FROM snapshots").fetchall()
        ids = [int(row["id"]) for row in rows]
        if keep > 0:
            survivors = {
                int(row["id"])
                for row in conn.execute(
                    "SELECT id FROM snapshots ORDER BY id DESC LIMIT ?", (keep,)
                ).fetchall()
            }
        else:
            survivors = set()
        doomed = [snapshot_id for snapshot_id in ids if snapshot_id not in survivors]
        if not doomed:
            return 0
        placeholders = ",".join("?" for _ in doomed)
        for table in SNAPSHOT_CHILD_TABLES:
            conn.execute(
                f"DELETE FROM {table} WHERE snapshot_id IN ({placeholders})", doomed
            )
        conn.execute(f"DELETE FROM snapshots WHERE id IN ({placeholders})", doomed)
        return len(doomed)

    # --------------------------------------------------------------- lectura
    def list_snapshots(self, limit: int = 50) -> list[dict]:
        with self._read() as conn:
            rows = conn.execute(
                "SELECT * FROM snapshots ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(row) for row in rows]

    def latest_snapshot_id(self) -> int | None:
        with self._read() as conn:
            row = conn.execute(
                "SELECT id FROM snapshots WHERE status != 'failed' ORDER BY id DESC LIMIT 1"
            ).fetchone()
        return int(row["id"]) if row else None

    def snapshot_summary(self, snapshot_id: int) -> dict | None:
        with self._read() as conn:
            row = conn.execute(
                "SELECT * FROM snapshots WHERE id = ?", (snapshot_id,)
            ).fetchone()
        return dict(row) if row else None

    def get_devices(self, snapshot_id: int) -> list[dict]:
        with self._read() as conn:
            rows = conn.execute(
                "SELECT * FROM devices WHERE snapshot_id = ? ORDER BY device_id", (snapshot_id,)
            ).fetchall()
        dispositivos = [dict(row) for row in rows]
        # Los servicios y la infraestructura se devuelven ya deserializados.
        for dispositivo in dispositivos:
            dispositivo["services"] = _as_json_list(dispositivo.get("services"))
            dispositivo["infrastructure"] = _as_json_object(dispositivo.get("infrastructure"))
        return dispositivos

    def get_interfaces(self, snapshot_id: int) -> list[dict]:
        with self._read() as conn:
            rows = conn.execute(
                "SELECT * FROM interfaces WHERE snapshot_id = ? ORDER BY device_id, name",
                (snapshot_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_neighbors(self, snapshot_id: int) -> list[dict]:
        with self._read() as conn:
            rows = conn.execute(
                "SELECT * FROM neighbors WHERE snapshot_id = ? ORDER BY device_id, local_interface",
                (snapshot_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_links(self, snapshot_id: int) -> list[dict]:
        with self._read() as conn:
            rows = conn.execute(
                "SELECT * FROM links WHERE snapshot_id = ? ORDER BY link_id", (snapshot_id,)
            ).fetchall()
        return [dict(row) for row in rows]

    def get_policies(self, snapshot_id: int) -> list[dict]:
        with self._read() as conn:
            rows = conn.execute(
                "SELECT * FROM firewall_policies WHERE snapshot_id = ? ORDER BY device_id, policy_id",
                (snapshot_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_config(self, snapshot_id: int, device_id: str) -> str:
        with self._read() as conn:
            row = conn.execute(
                "SELECT content FROM configs WHERE snapshot_id = ? AND device_id = ?",
                (snapshot_id, device_id),
            ).fetchone()
        return row["content"] if row else ""

    def get_configs(self, snapshot_id: int) -> dict[str, str]:
        """Mapa device_id -> texto de configuracion sanitizada."""
        with self._read() as conn:
            rows = conn.execute(
                "SELECT device_id, content FROM configs WHERE snapshot_id = ? ORDER BY device_id",
                (snapshot_id,),
            ).fetchall()
        return {row["device_id"]: (row["content"] or "") for row in rows}

    def get_findings(self, snapshot_id: int) -> list[dict]:
        with self._read() as conn:
            rows = conn.execute(
                "SELECT * FROM findings WHERE snapshot_id = ? ORDER BY finding_id", (snapshot_id,)
            ).fetchall()
        return [dict(row) for row in rows]

    def get_cve_alerts(self, snapshot_id: int) -> list[dict]:
        with self._read() as conn:
            rows = conn.execute(
                "SELECT * FROM cve_alerts WHERE snapshot_id = ? ORDER BY cve_id", (snapshot_id,)
            ).fetchall()
        return [dict(row) for row in rows]

    # ------------------------------------------------------------- restauracion
    def snapshot_payload(self, snapshot_id: int) -> dict:
        """Todo lo necesario para reconstruir el grafo de un snapshot.

        Devuelve un diccionario con las secciones ``snapshot``, ``devices``,
        ``interfaces``, ``neighbors``, ``links``, ``policies``, ``findings``,
        ``cve_alerts`` y ``configs``. Los datos vienen con la forma de los modelos
        de ``backend/models/schemas.py``, no como objetos del dominio.

        Cada fila conserva el nombre de la columna (``device_id``, ``link_id``,
        ``finding_id``, ``evidence``) y anade el alias del modelo (``id``,
        ``local_device_id``, ``evidence_cli``), de modo que sirve tanto para leer
        la tabla como para construir los modelos sin pasos intermedios.
        """
        with self._read() as conn:
            row = conn.execute("SELECT * FROM snapshots WHERE id = ?", (snapshot_id,)).fetchone()
            devices = conn.execute(
                "SELECT * FROM devices WHERE snapshot_id = ? ORDER BY device_id", (snapshot_id,)
            ).fetchall()
            interfaces = conn.execute(
                "SELECT * FROM interfaces WHERE snapshot_id = ? ORDER BY device_id, name",
                (snapshot_id,),
            ).fetchall()
            neighbors = conn.execute(
                "SELECT * FROM neighbors WHERE snapshot_id = ? ORDER BY device_id, local_interface",
                (snapshot_id,),
            ).fetchall()
            links = conn.execute(
                "SELECT * FROM links WHERE snapshot_id = ? ORDER BY link_id", (snapshot_id,)
            ).fetchall()
            policies = conn.execute(
                "SELECT * FROM firewall_policies WHERE snapshot_id = ? ORDER BY device_id, policy_id",
                (snapshot_id,),
            ).fetchall()
            findings = conn.execute(
                "SELECT * FROM findings WHERE snapshot_id = ? ORDER BY finding_id", (snapshot_id,)
            ).fetchall()
            alerts = conn.execute(
                "SELECT * FROM cve_alerts WHERE snapshot_id = ? ORDER BY cve_id", (snapshot_id,)
            ).fetchall()
            configs = conn.execute(
                "SELECT device_id, content FROM configs WHERE snapshot_id = ? ORDER BY device_id",
                (snapshot_id,),
            ).fetchall()

        return {
            "snapshot": dict(row) if row else None,
            "devices": [_device_payload(item) for item in devices],
            "interfaces": [_interface_payload(item) for item in interfaces],
            "neighbors": [_neighbor_payload(item) for item in neighbors],
            "links": [_link_payload(item) for item in links],
            "policies": [_policy_payload(item) for item in policies],
            "findings": [_finding_payload(item) for item in findings],
            "cve_alerts": [_alert_payload(item) for item in alerts],
            "configs": {item["device_id"]: (item["content"] or "") for item in configs},
        }

    # --------------------------------------------------------------- drift
    def drift(self, from_id: int, to_id: int) -> dict:
        """Compara dos snapshots y devuelve el config drift detectado."""
        old_devices = {d["device_id"]: d for d in self.get_devices(from_id)}
        new_devices = {d["device_id"]: d for d in self.get_devices(to_id)}
        added = sorted(set(new_devices) - set(old_devices))
        removed = sorted(set(old_devices) - set(new_devices))

        config_changes = []
        for device_id in sorted(set(old_devices) & set(new_devices)):
            old_hash = self._config_hash(from_id, device_id)
            new_hash = self._config_hash(to_id, device_id)
            if old_hash != new_hash:
                config_changes.append(
                    {
                        "device_id": device_id,
                        "old_sha256": old_hash,
                        "new_sha256": new_hash,
                    }
                )

        old_links = self._link_ids(from_id)
        new_links = self._link_ids(to_id)
        old_findings = {f["finding_id"]: f for f in self.get_findings(from_id)}
        new_findings = {f["finding_id"]: f for f in self.get_findings(to_id)}

        return {
            "from_snapshot": from_id,
            "to_snapshot": to_id,
            "devices_added": added,
            "devices_removed": removed,
            "config_changes": config_changes,
            "links_added": sorted(new_links - old_links),
            "links_removed": sorted(old_links - new_links),
            "findings_new": sorted(set(new_findings) - set(old_findings)),
            "findings_resolved": sorted(set(old_findings) - set(new_findings)),
        }

    def _config_hash(self, snapshot_id: int, device_id: str) -> str:
        with self._read() as conn:
            row = conn.execute(
                "SELECT sha256 FROM configs WHERE snapshot_id = ? AND device_id = ?",
                (snapshot_id, device_id),
            ).fetchone()
        return row["sha256"] if row else ""

    def _link_ids(self, snapshot_id: int) -> set[str]:
        with self._read() as conn:
            rows = conn.execute(
                "SELECT link_id FROM links WHERE snapshot_id = ?", (snapshot_id,)
            ).fetchall()
        return {row["link_id"] for row in rows}

    # --------------------------------------------------------------- CVE cache
    def cache_cves(self, entries: list[dict]) -> None:
        with self._write() as conn:
            for entry in entries:
                conn.execute(
                    "INSERT OR REPLACE INTO cve_cache (cve_id, vendor, product, cvss, severity,"
                    " known_exploited, summary, url, ranges, fetched_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (
                        entry.get("cve_id", ""),
                        entry.get("vendor", ""),
                        entry.get("product", ""),
                        entry.get("cvss"),
                        entry.get("severity", ""),
                        int(bool(entry.get("known_exploited"))),
                        entry.get("summary", ""),
                        entry.get("url", ""),
                        json.dumps(entry.get("affected_ranges", []), ensure_ascii=False),
                        _now(),
                    ),
                )

    def cached_cves(self) -> list[dict]:
        with self._read() as conn:
            rows = conn.execute("SELECT * FROM cve_cache").fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["affected_ranges"] = json.loads(item.get("ranges") or "[]")
            item["known_exploited"] = bool(item.get("known_exploited"))
            result.append(item)
        return result


# -------------------------------------------------------------(payloads)
def _device_payload(row: dict) -> dict:
    """Fila de ``devices`` con la forma del modelo ``Device``."""
    return {
        "device_id": row["device_id"],
        "id": row["device_id"],
        "hostname": row["hostname"] or "",
        "vendor": row["vendor"] or "",
        "model": row["model"] or "",
        "os_name": row["os_name"] or "",
        "os_version": row["os_version"] or "",
        "role": row["role"] or "",
        "mgmt_ip": row["mgmt_ip"] or "",
        "site": row["site"] or "",
        "serial": row["serial"] or "",
        "status": row["status"] or "",
        "error_kind": row["error_kind"],
    }


def _interface_payload(row: dict) -> dict:
    """Fila de ``interfaces`` con la forma del modelo ``Interface``."""
    return {
        "device_id": row["device_id"],
        "name": row["name"],
        "mode": row["mode"] or "",
        "native_vlan": row["native_vlan"],
        "allowed_vlans": _as_int_list(row["allowed_vlans"]),
        "speed_mbps": row["speed_mbps"],
        "duplex": row["duplex"] or "",
        "mtu": row["mtu"],
        "ip_address": row["ip_address"] or "",
        "prefix_len": row["prefix_len"],
        "bpdu_guard": _as_bool(row["bpdu_guard"]),
        "loop_protect": _as_bool(row["loop_protect"]),
        "stp_mode": row["stp_mode"] or "",
        "stp_priority": row["stp_priority"],
    }


def _neighbor_payload(row: dict) -> dict:
    """Fila de ``neighbors`` con la forma del modelo ``Neighbor``."""
    return {
        "device_id": row["device_id"],
        "local_device_id": row["device_id"],
        "local_interface": row["local_interface"] or "",
        "remote_hostname": row["remote_hostname"] or "",
        "remote_ip": row["remote_ip"] or "",
        "remote_interface": row["remote_interface"] or "",
        "protocol": row["protocol"] or "",
    }


def _link_payload(row: dict) -> dict:
    """Fila de ``links`` con la forma del modelo ``Link``."""
    return {
        "link_id": row["link_id"],
        "id": row["link_id"],
        "a_device_id": row["a_device_id"] or "",
        "a_interface": row["a_interface"] or "",
        "b_device_id": row["b_device_id"] or "",
        "b_interface": row["b_interface"] or "",
        "layer": row["layer"] or "",
        "discovery_protocol": row["discovery_protocol"] or "",
        "up": _as_bool(row["up"]),
        "speed_mbps": row["speed_mbps"],
        "mtu_a": row["mtu_a"],
        "mtu_b": row["mtu_b"],
        "vlan_native_a": row["vlan_native_a"],
        "vlan_native_b": row["vlan_native_b"],
        "subnet_a": row["subnet_a"] or "",
        "subnet_b": row["subnet_b"] or "",
        "notes": row["notes"] or "",
    }


def _policy_payload(row: dict) -> dict:
    """Fila de ``firewall_policies`` con la forma del modelo ``FirewallPolicy``."""
    return {
        "device_id": row["device_id"],
        "policy_id": row["policy_id"],
        "name": row["name"] or "",
        "src": row["src"] or "",
        "dst": row["dst"] or "",
        "action": row["action"] or "",
        "service": row["service"] or "",
        "schedule": row["schedule"] or "",
        "utm_enabled": _as_bool(row["utm_enabled"]),
        "ips_enabled": _as_bool(row["ips_enabled"]),
        "log_enabled": _as_bool(row["log_enabled"]),
        "nat": _as_bool(row["nat"]),
    }


def _finding_payload(row: dict) -> dict:
    """Fila de ``findings`` con la forma del modelo ``Finding``."""
    try:
        evidence = json.loads(row["evidence"] or "[]")
    except (TypeError, ValueError):
        evidence = []
    if not isinstance(evidence, list):
        evidence = []
    return {
        "finding_id": row["finding_id"],
        "id": row["finding_id"],
        "category": row["category"] or "",
        "severity": row["severity"] or "",
        "title": row["title"] or "",
        "description": row["description"] or "",
        "devices": _as_str_list(row["devices"]),
        "link_id": row["link_id"] or None,
        "evidence": row["evidence"] or "",
        "evidence_cli": [str(line) for line in evidence],
        "remediation": row["remediation"] or "",
        "reference": row["reference"] or "",
        "detected_at": row["detected_at"] or "",
    }


def _alert_payload(row: dict) -> dict:
    """Fila de ``cve_alerts`` con la forma del modelo ``CVEAlert``."""
    return {
        "cve_id": row["cve_id"],
        "device_id": row["device_id"] or "",
        "devices": _as_str_list(row["device_id"]),
        "vendor": row["vendor"] or "",
        "product": row["product"] or "",
        "severity": row["severity"] or "",
        "cvss": row["cvss"],
        "affected_version": row["affected_version"] or "",
        "fixed_version": row["fixed_version"] or "",
        "known_exploited": _as_bool(row["known_exploited"]),
        "summary": row["summary"] or "",
        "url": row["url"] or "",
        "source": row["source"] or "",
        "detected_at": row["detected_at"] or "",
    }
