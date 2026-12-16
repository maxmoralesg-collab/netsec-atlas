"""Persistencia de snapshots en SQLite.

Cada escaneo se guarda como un snapshot completo (equipos, interfaces, enlaces, configs
sanitizadas, hallazgos y alertas) para poder comparar dos escaneos y detectar config drift.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

from ..models.schemas import TopologyGraph

SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Storage:
    """Acceso a la base SQLite con escritura serializada."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._lock = threading.Lock()
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys=ON")
        self.init_schema()

    def init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------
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
        """Persiste un snapshot completo y devuelve su identificador."""
        with self._lock:
            cursor = self._conn.execute(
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
            snapshot_id = int(cursor.lastrowid)
            self._save_devices(snapshot_id, devices or [])
            self._save_interfaces(snapshot_id, interfaces or {})
            self._save_neighbors(snapshot_id, neighbors or {})
            self._save_links(snapshot_id, graph.edges)
            self._save_policies(snapshot_id, policies or {})
            self._save_configs(snapshot_id, configs or {})
            self._save_findings(snapshot_id, graph.findings)
            self._save_cve_alerts(snapshot_id, graph.cve_alerts)
            self._conn.commit()
        return snapshot_id

    def _save_devices(self, snapshot_id: int, devices: list) -> None:
        for device in devices:
            self._conn.execute(
                "INSERT OR REPLACE INTO devices (snapshot_id, device_id, hostname, vendor, model,"
                " os_name, os_version, role, mgmt_ip, site, serial, status, error_kind)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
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
                ),
            )

    def _save_interfaces(self, snapshot_id: int, interfaces: dict) -> None:
        for device_id, items in interfaces.items():
            for interface in items:
                self._conn.execute(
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

    def _save_neighbors(self, snapshot_id: int, neighbors: dict) -> None:
        for device_id, items in neighbors.items():
            for neighbor in items:
                self._conn.execute(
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

    def _save_links(self, snapshot_id: int, links: list) -> None:
        for link in links:
            self._conn.execute(
                "INSERT OR REPLACE INTO links (snapshot_id, link_id, a_device_id, a_interface,"
                " b_device_id, b_interface, layer, discovery_protocol, mtu_a, mtu_b,"
                " vlan_native_a, vlan_native_b, subnet_a, subnet_b, notes)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    snapshot_id,
                    link.id,
                    link.a_device_id,
                    link.a_interface,
                    link.b_device_id,
                    link.b_interface,
                    link.layer.value,
                    link.discovery_protocol,
                    link.mtu_a,
                    link.mtu_b,
                    link.vlan_native_a,
                    link.vlan_native_b,
                    link.subnet_a,
                    link.subnet_b,
                    link.notes,
                ),
            )

    def _save_policies(self, snapshot_id: int, policies: dict) -> None:
        for device_id, items in policies.items():
            for policy in items:
                self._conn.execute(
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

    def _save_configs(self, snapshot_id: int, configs: dict) -> None:
        for device_id, content in configs.items():
            data = content or ""
            digest = hashlib.sha256(data.encode("utf-8")).hexdigest()
            self._conn.execute(
                "INSERT OR REPLACE INTO configs (snapshot_id, device_id, sha256, line_count, content)"
                " VALUES (?,?,?,?,?)",
                (snapshot_id, device_id, digest, len(data.splitlines()), data),
            )

    def _save_findings(self, snapshot_id: int, findings: list) -> None:
        for finding in findings:
            self._conn.execute(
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

    def _save_cve_alerts(self, snapshot_id: int, alerts: list) -> None:
        for alert in alerts:
            self._conn.execute(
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

    # ------------------------------------------------------------------
    def list_snapshots(self, limit: int = 50) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM snapshots ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(row) for row in rows]

    def latest_snapshot_id(self) -> int | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT id FROM snapshots WHERE status != 'failed' ORDER BY id DESC LIMIT 1"
            ).fetchone()
        return int(row["id"]) if row else None

    def snapshot_summary(self, snapshot_id: int) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM snapshots WHERE id = ?", (snapshot_id,)
            ).fetchone()
        return dict(row) if row else None

    def get_devices(self, snapshot_id: int) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM devices WHERE snapshot_id = ? ORDER BY device_id", (snapshot_id,)
            ).fetchall()
        return [dict(row) for row in rows]

    def get_config(self, snapshot_id: int, device_id: str) -> str:
        with self._lock:
            row = self._conn.execute(
                "SELECT content FROM configs WHERE snapshot_id = ? AND device_id = ?",
                (snapshot_id, device_id),
            ).fetchone()
        return row["content"] if row else ""

    def get_findings(self, snapshot_id: int) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM findings WHERE snapshot_id = ? ORDER BY finding_id", (snapshot_id,)
            ).fetchall()
        return [dict(row) for row in rows]

    def get_cve_alerts(self, snapshot_id: int) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM cve_alerts WHERE snapshot_id = ?", (snapshot_id,)
            ).fetchall()
        return [dict(row) for row in rows]

    # ------------------------------------------------------------------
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
        with self._lock:
            row = self._conn.execute(
                "SELECT sha256 FROM configs WHERE snapshot_id = ? AND device_id = ?",
                (snapshot_id, device_id),
            ).fetchone()
        return row["sha256"] if row else ""

    def _link_ids(self, snapshot_id: int) -> set[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT link_id FROM links WHERE snapshot_id = ?", (snapshot_id,)
            ).fetchall()
        return {row["link_id"] for row in rows}

    # ------------------------------------------------------------------
    def cache_cves(self, entries: list[dict]) -> None:
        with self._lock:
            for entry in entries:
                self._conn.execute(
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
            self._conn.commit()

    def cached_cves(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM cve_cache").fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["affected_ranges"] = json.loads(item.get("ranges") or "[]")
            item["known_exploited"] = bool(item.get("known_exploited"))
            result.append(item)
        return result
