-- Esquema base del catálogo (version 0 de PRAGMA user_version).
-- Las mejoras posteriores (indices, columnas nuevas) NO se anaden aqui: van como
-- migraciones en backend/db/storage.py, de forma que una base ya desplegada con el
-- esquema v0 se actualiza sin perder datos.

PRAGMA journal_mode=WAL;

CREATE TABLE IF NOT EXISTS snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    mode TEXT NOT NULL,
    status TEXT NOT NULL,
    device_count INTEGER DEFAULT 0,
    link_count INTEGER DEFAULT 0,
    finding_count INTEGER DEFAULT 0,
    note TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS devices (
    snapshot_id INTEGER NOT NULL,
    device_id TEXT NOT NULL,
    hostname TEXT,
    vendor TEXT,
    model TEXT,
    os_name TEXT,
    os_version TEXT,
    role TEXT,
    mgmt_ip TEXT,
    site TEXT,
    serial TEXT,
    status TEXT,
    error_kind TEXT,
    PRIMARY KEY (snapshot_id, device_id)
);

CREATE TABLE IF NOT EXISTS configs (
    snapshot_id INTEGER NOT NULL,
    device_id TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    line_count INTEGER DEFAULT 0,
    content TEXT,
    PRIMARY KEY (snapshot_id, device_id)
);

CREATE TABLE IF NOT EXISTS interfaces (
    snapshot_id INTEGER NOT NULL,
    device_id TEXT NOT NULL,
    name TEXT NOT NULL,
    mode TEXT,
    native_vlan INTEGER,
    allowed_vlans TEXT,
    speed_mbps INTEGER,
    duplex TEXT,
    mtu INTEGER,
    ip_address TEXT,
    prefix_len INTEGER,
    bpdu_guard INTEGER DEFAULT 0,
    loop_protect INTEGER DEFAULT 0,
    stp_mode TEXT,
    stp_priority INTEGER,
    PRIMARY KEY (snapshot_id, device_id, name)
);

CREATE TABLE IF NOT EXISTS neighbors (
    snapshot_id INTEGER NOT NULL,
    device_id TEXT NOT NULL,
    local_interface TEXT,
    remote_hostname TEXT,
    remote_ip TEXT,
    remote_interface TEXT,
    protocol TEXT
);

CREATE TABLE IF NOT EXISTS links (
    snapshot_id INTEGER NOT NULL,
    link_id TEXT NOT NULL,
    a_device_id TEXT,
    a_interface TEXT,
    b_device_id TEXT,
    b_interface TEXT,
    layer TEXT,
    discovery_protocol TEXT,
    mtu_a INTEGER,
    mtu_b INTEGER,
    vlan_native_a INTEGER,
    vlan_native_b INTEGER,
    subnet_a TEXT,
    subnet_b TEXT,
    notes TEXT,
    PRIMARY KEY (snapshot_id, link_id)
);

CREATE TABLE IF NOT EXISTS firewall_policies (
    snapshot_id INTEGER NOT NULL,
    device_id TEXT NOT NULL,
    policy_id TEXT NOT NULL,
    name TEXT,
    src TEXT,
    dst TEXT,
    action TEXT,
    service TEXT,
    schedule TEXT,
    utm_enabled INTEGER DEFAULT 0,
    ips_enabled INTEGER DEFAULT 0,
    log_enabled INTEGER DEFAULT 0,
    nat INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS findings (
    snapshot_id INTEGER NOT NULL,
    finding_id TEXT NOT NULL,
    category TEXT,
    severity TEXT,
    title TEXT,
    description TEXT,
    devices TEXT,
    link_id TEXT,
    evidence TEXT,
    remediation TEXT,
    reference TEXT,
    detected_at TEXT,
    PRIMARY KEY (snapshot_id, finding_id)
);

CREATE TABLE IF NOT EXISTS cve_alerts (
    snapshot_id INTEGER NOT NULL,
    cve_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    vendor TEXT,
    product TEXT,
    severity TEXT,
    cvss REAL,
    affected_version TEXT,
    fixed_version TEXT,
    known_exploited INTEGER DEFAULT 0,
    summary TEXT,
    url TEXT,
    source TEXT,
    detected_at TEXT
);

CREATE TABLE IF NOT EXISTS cve_cache (
    cve_id TEXT PRIMARY KEY,
    vendor TEXT,
    product TEXT,
    cvss REAL,
    severity TEXT,
    known_exploited INTEGER DEFAULT 0,
    summary TEXT,
    url TEXT,
    ranges TEXT,
    fetched_at TEXT
);
