"""Schemas Pydantic v2 del modelo normalizado.

El modelo es comun a las cinco marcas: cada driver traduce la sintesis nativa a estas
estructuras y el resto del sistema (motor, auditor, API y frontend) trabaja solo contra
este contrato.
"""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field


class Vendor(str, Enum):
    CISCO = "cisco"
    FORTINET = "fortinet"
    HUAWEI = "huawei"
    ARUBA = "aruba"
    MIKROTIK = "mikrotik"
    PALOALTO = "paloalto"
    LINUX = "linux"


class DeviceRole(str, Enum):
    FIREWALL = "firewall"
    ROUTER = "router"
    CORE_SWITCH = "core_switch"
    DISTRIBUTION_SWITCH = "distribution_switch"
    ACCESS_SWITCH = "access_switch"
    BRANCH_ROUTER = "branch_router"
    SERVER = "server"
    HOST = "host"
    CLOUD = "cloud"


class InterfaceMode(str, Enum):
    ACCESS = "access"
    TRUNK = "trunk"
    ROUTED = "routed"
    BRIDGE = "bridge"
    UNKNOWN = "unknown"


class DiscoveryProtocol(str, Enum):
    LLDP = "lldp"
    CDP = "cdp"
    MNDP = "mndp"
    OSPF = "ospf"
    STATIC = "static"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class FindingCategory(str, Enum):
    INCOMPATIBILITY = "incompatibility"
    LOOP = "loop"
    CLI_HARDENING = "cli_hardening"
    FIREWALL_POLICY = "firewall_policy"
    CVE_UPDATE = "cve_update"


class LinkLayer(str, Enum):
    L2 = "L2"
    L3 = "L3"


class ServiceExposure(str, Enum):
    """Zona de la red en la que se expone un servicio."""

    WAN = "wan"
    DMZ = "dmz"
    LAN = "lan"
    INTERNAL = "internal"
    UNKNOWN = "unknown"


class DeviceService(BaseModel):
    """Servicio que un equipo declara exponer.

    Los datos son declarativos: los declara el operador en el inventario y la
    plataforma no los deduce ni los verifica contra el equipo. Sirven para
    saber que expone cada activo y quien responde por el.
    """

    name: str
    port: int | None = None
    protocol: str = ""
    description: str = ""
    exposure: ServiceExposure = ServiceExposure.UNKNOWN
    critical: bool = False
    owner: str = ""


class DeviceInfrastructure(BaseModel):
    """Sobre que corre el equipo y donde vive.

    Platform es la tecnologia que lo hospeda (vmware, kvm, aws, baremetal...),
    os el sistema operativo y location la posicion fisica (rack, sala, U).
    """

    platform: str = ""
    platform_detail: str = ""
    os: str = ""
    os_detail: str = ""
    hosting: str = ""
    location: str = ""
    provider: str = ""
    notes: str = ""


class Device(BaseModel):
    id: str
    hostname: str = ""
    vendor: Vendor
    model: str = ""
    os_name: str = ""
    os_version: str = ""
    role: DeviceRole = DeviceRole.ACCESS_SWITCH
    mgmt_ip: str = ""
    site: str = ""
    serial: str = ""
    source_mode: str = "mock_lab"
    status: str = "ok"
    error_kind: str | None = None
    raw_config: str = ""
    # El valor de la community SNMP se juzga ANTES de sanear la configuracion:
    # aqui solo queda el veredicto (booleano), nunca el secreto.
    snmp_community_present: bool = False
    snmp_community_weak: bool = False
    discovered_at: str = ""
    # Servicios que declara el equipo y la infraestructura que lo sostiene.
    # Son datos declarativos del inventario: la plataforma no los deduce.
    services: list[DeviceService] = Field(default_factory=list)
    infrastructure: DeviceInfrastructure = Field(default_factory=DeviceInfrastructure)


class Interface(BaseModel):
    device_id: str
    name: str
    alias: str = ""
    mode: InterfaceMode = InterfaceMode.UNKNOWN
    native_vlan: int | None = None
    allowed_vlans: list[int] = Field(default_factory=list)
    speed_mbps: int | None = None
    duplex: str = ""
    mtu: int | None = None
    ip_address: str = ""
    prefix_len: int | None = None
    is_up: bool = True
    stp_enabled: bool = True
    bpdu_guard: bool = False
    loop_protect: bool = False
    description: str = ""
    # Atributos extendidos requeridos por los analizadores (STP, OSPF).
    stp_mode: str = ""
    stp_priority: int | None = None
    stp_port_state: str = ""
    lldp_enabled: bool = True
    ospf_area: str = ""
    ospf_hello: int | None = None
    ospf_dead: int | None = None


class Neighbor(BaseModel):
    local_device_id: str
    local_interface: str
    remote_hostname: str = ""
    remote_ip: str = ""
    remote_interface: str = ""
    protocol: DiscoveryProtocol = DiscoveryProtocol.LLDP
    raw: str = ""


class Link(BaseModel):
    id: str
    a_device_id: str
    a_interface: str
    b_device_id: str
    b_interface: str = ""
    layer: LinkLayer = LinkLayer.L2
    discovery_protocol: str = ""
    up: bool = True
    speed_mbps: int | None = None
    mtu_a: int | None = None
    mtu_b: int | None = None
    vlan_native_a: int | None = None
    vlan_native_b: int | None = None
    subnet_a: str = ""
    subnet_b: str = ""
    notes: str = ""
    one_sided: bool = False


class FirewallPolicy(BaseModel):
    device_id: str
    policy_id: str
    name: str = ""
    src: str = "any"
    dst: str = "any"
    srcaddr: str = ""
    dstaddr: str = ""
    srcintf: str = ""
    dstintf: str = ""
    action: str = "accept"
    service: str = "ALL"
    schedule: str = "always"
    utm_enabled: bool = False
    ips_enabled: bool = False
    log_enabled: bool = False
    nat: bool = False


class EvidenceLine(BaseModel):
    line_no: int
    text: str


class Finding(BaseModel):
    id: str
    category: FindingCategory
    severity: Severity
    title: str
    description: str = ""
    devices: list[str] = Field(default_factory=list)
    link_id: str | None = None
    evidence_cli: list[str] = Field(default_factory=list)
    evidence_lines: list[EvidenceLine] = Field(default_factory=list)
    remediation: str = ""
    reference: str = ""
    detected_at: str = ""


class CVEAlert(BaseModel):
    cve_id: str
    devices: list[str] = Field(default_factory=list)
    vendor: str
    product: str
    severity: Severity
    cvss: float | None = None
    affected_version: str = ""
    fixed_version: str = ""
    known_exploited: bool = False
    summary: str = ""
    url: str = ""
    source: str = "seed"
    detected_at: str = ""


class DeviceNode(BaseModel):
    id: str
    label: str
    vendor: str
    role: str
    model: str = ""
    os_version: str = ""
    mgmt_ip: str = ""
    severity: str = "none"
    unresolved: bool = False
    alert_count: int = 0
    critical_count: int = 0
    # Servicios que declara el inventario para este equipo.
    services_count: int = 0


class TopologyGraph(BaseModel):
    nodes: list[DeviceNode] = Field(default_factory=list)
    edges: list[Link] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    cve_alerts: list[CVEAlert] = Field(default_factory=list)
    generated_at: str = ""
    snapshot_id: int | None = None
    mode: str = "mock_lab"
    stats: dict[str, int] = Field(default_factory=dict)


class DeviceSnapshot(BaseModel):
    device: Device
    interfaces: list[Interface] = Field(default_factory=list)
    neighbors: list[Neighbor] = Field(default_factory=list)
    firewall_policies: list[FirewallPolicy] = Field(default_factory=list)
