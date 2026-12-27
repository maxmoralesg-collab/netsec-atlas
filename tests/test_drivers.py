"""Los cinco drivers parsean el laboratorio simulado."""

from __future__ import annotations

import pytest

from backend.drivers.base import DeviceSpec
from backend.drivers.registry import available_drivers, get_driver
from backend.mock_lab.loader import device_specs

EXPECTED = {
    "FW-EDGE-FORTI01": ("fortinet", "FortiOS", "7.2.4"),
    "RTR-ISP-MK01": ("mikrotik", "RouterOS", "7.12"),
    "CORE-CISCO-01": ("cisco", "IOS-XE", "17.6.3"),
    "DIST-HUAWEI-01": ("huawei", "VRP", "8.180"),
    "ACC-ARUBA-01": ("aruba", "AOS-CX", "10.10.0002"),
    "ACC-CISCO-02": ("cisco", "IOS", "15.2(4)E10"),
    "BRANCH-MK-02": ("mikrotik", "RouterOS", "7.10"),
    "SRV-APP-LNX01": ("linux", "Linux", "6.8.0-45-generic"),
}


def _collect(device_id: str):
    entry = next(d for d in device_specs() if d["id"] == device_id)
    driver = get_driver(entry["vendor"])
    return driver.collect(
        DeviceSpec(
            id=entry["id"],
            vendor=entry["vendor"],
            role=entry.get("role", "access_switch"),
            model=entry.get("model", ""),
            mgmt_ip=entry.get("mgmt_ip", ""),
            site=entry.get("site", ""),
            mode="mock_lab",
        )
    )


def test_registro_de_drivers():
    drivers = available_drivers()
    for vendor in ("cisco", "fortinet", "huawei", "aruba", "mikrotik"):
        assert vendor in drivers
    assert "paloalto" in drivers
    assert "linux" in drivers


@pytest.mark.parametrize("device_id", sorted(EXPECTED))
def test_driver_parsea_version(device_id):
    vendor, os_name, version = EXPECTED[device_id]
    snapshot = _collect(device_id)
    assert snapshot.device.vendor.value == vendor
    assert snapshot.device.os_name == os_name
    assert snapshot.device.os_version == version
    assert snapshot.device.hostname == device_id


@pytest.mark.parametrize("device_id", sorted(EXPECTED))
def test_driver_parsea_interfaces(device_id):
    snapshot = _collect(device_id)
    assert len(snapshot.interfaces) >= 1
    for interface in snapshot.interfaces:
        assert interface.device_id == device_id
        assert interface.name


@pytest.mark.parametrize("device_id", sorted(EXPECTED))
def test_driver_parsea_vecinos(device_id):
    snapshot = _collect(device_id)
    for neighbor in snapshot.neighbors:
        assert neighbor.local_device_id == device_id
        assert neighbor.protocol


def test_fortinet_parsea_politicas():
    snapshot = _collect("FW-EDGE-FORTI01")
    assert len(snapshot.firewall_policies) == 2
    policy = snapshot.firewall_policies[0]
    assert policy.src == "any"
    assert policy.dst == "any"
    assert policy.action == "accept"
    assert not policy.utm_enabled
    assert not policy.ips_enabled


def test_cisco_parsea_vlans_y_stp():
    snapshot = _collect("CORE-CISCO-01")
    trunk = next(i for i in snapshot.interfaces if i.name == "GigabitEthernet1/0/24")
    assert trunk.mode.value == "trunk"
    assert trunk.native_vlan == 1
    assert trunk.allowed_vlans == [1, 10, 20, 30]
    assert trunk.stp_mode == "pvst"
    routed = next(i for i in snapshot.interfaces if i.name == "TenGigabitEthernet1/1/1")
    assert routed.mode.value == "routed"
    assert routed.ip_address == "198.51.100.1"
    assert routed.prefix_len == 30
    assert routed.ospf_hello == 10
    assert routed.ospf_dead == 40
    assert routed.ospf_area == "0.0.0.10"


def test_huawei_parsea_pvid_y_mtu():
    snapshot = _collect("DIST-HUAWEI-01")
    trunk = next(i for i in snapshot.interfaces if i.name == "XGE1/0/24")
    assert trunk.mode.value == "trunk"
    assert trunk.native_vlan == 99
    assert trunk.allowed_vlans == [1, 10, 30, 99]
    assert trunk.mtu == 9000
    assert trunk.stp_mode == "mstp"
    lldp_off = next(i for i in snapshot.interfaces if i.name == "XGE1/0/23")
    assert lldp_off.lldp_enabled is False


def test_aruba_parsea_trunk_y_velocidad():
    snapshot = _collect("ACC-ARUBA-01")
    trunk = next(i for i in snapshot.interfaces if i.name == "1/1/49")
    assert trunk.mode.value == "trunk"
    assert trunk.allowed_vlans == [10, 20]
    assert trunk.mtu == 1500
    half = next(i for i in snapshot.interfaces if i.name == "1/1/50")
    assert half.duplex == "half"
    unprotected = next(i for i in snapshot.interfaces if i.name == "1/1/48")
    assert unprotected.bpdu_guard is False
    assert unprotected.loop_protect is False


def test_mikrotik_parsea_bridge_pvid_y_ospf():
    snapshot = _collect("BRANCH-MK-02")
    bridge_port = next(i for i in snapshot.interfaces if i.name == "ether2")
    assert bridge_port.mode.value == "bridge"
    assert bridge_port.native_vlan == 10
    routed = next(i for i in snapshot.interfaces if i.name == "ether3")
    assert routed.ip_address == "192.0.2.5"
    assert routed.prefix_len == 30
    isp = _collect("RTR-ISP-MK01")
    ospf = next(i for i in isp.interfaces if i.name == "sfp-sfpplus1")
    assert ospf.ospf_hello == 30
    assert ospf.ospf_dead == 120
    assert ospf.ospf_area == "0.0.0.0"


def test_linux_parsea_hostname_interfaces_y_vecinos():
    snapshot = _collect("SRV-APP-LNX01")
    assert snapshot.device.vendor.value == "linux"
    assert snapshot.device.hostname == "SRV-APP-LNX01"
    assert snapshot.device.role.value == "server"
    assert snapshot.device.model == "ProLiant DL360 Gen10"
    eth0 = next(i for i in snapshot.interfaces if i.name == "eth0")
    assert eth0.mode.value == "routed"
    assert eth0.ip_address == "10.20.0.60"
    assert eth0.prefix_len == 24
    assert eth0.mtu == 1500
    assert eth0.speed_mbps == 1000
    assert eth0.duplex == "full"
    assert eth0.is_up is True
    neighbor = next(n for n in snapshot.neighbors if n.remote_hostname == "CORE-CISCO-01")
    assert neighbor.local_interface == "eth0"
    assert neighbor.remote_interface == "GigabitEthernet1/0/25"


def test_configuracion_sanitizada():
    snapshot = _collect("DIST-HUAWEI-01")
    assert "public" not in snapshot.device.raw_config
    assert REDACTED_EXPECTED in snapshot.device.raw_config


REDACTED_EXPECTED = "***REDACTED***"

# ----------------------------------------------------------------------
# Vecindad: CDP, LLDP y lldpcli
# ----------------------------------------------------------------------
BLOQUE_CDP = """Device ID: SW1.example.com
Entry address(es):
  IP address: 10.0.0.1
Platform: cisco WS-C2960X,  Capabilities: Switch IGMP
Interface: GigabitEthernet1/0/1,  Port ID (outgoing port): GigabitEthernet0/22
Device ID: SW2.example.com
Entry address(es):
  IP address: 10.0.0.2
Platform: cisco WS-C2960X,  Capabilities: Switch IGMP
Interface: GigabitEthernet1/0/3,  Port ID (outgoing port): GigabitEthernet0/24
"""

BLOQUE_LLDP = """Local Interface: Gi1/0/1
  System Name: SW9
  Port ID: Gi1/0/2
Local Interface: Gi1/0/3
  System Name: SW10
  Port ID: Gi1/0/4
"""

SALIDA_LLDPCLI = """Interface: eth0, 
System Name: CORE-CISCO-01
Port ID: GigabitEthernet1/0/25
Chassis ID: 00:11:22:33:44:55
"""


def test_lldp_bloque_cdp_devuelve_todos_los_vecinos():
    from backend.drivers.lldp import parse_lldp_neighbors

    vecinos = parse_lldp_neighbors(BLOQUE_CDP)
    assert len(vecinos) == 2
    assert [v.remote_hostname for v in vecinos] == ["SW1", "SW2"]
    assert [v.protocol.value for v in vecinos] == ["cdp", "cdp"]
    assert vecinos[0].local_interface == "GigabitEthernet1/0/1"
    assert vecinos[0].remote_interface == "GigabitEthernet0/22"


def test_lldp_bloque_lldp_devuelve_todos_los_vecinos():
    from backend.drivers.lldp import parse_lldp_neighbors

    vecinos = parse_lldp_neighbors(BLOQUE_LLDP)
    assert len(vecinos) == 2
    assert [v.remote_hostname for v in vecinos] == ["SW9", "SW10"]
    assert [v.protocol.value for v in vecinos] == ["lldp", "lldp"]
    assert vecinos[0].local_interface == "Gi1/0/1"
    assert vecinos[0].remote_interface == "Gi1/0/2"


def test_lldp_forma_lldpcli_no_lanza_excepcion():
    from backend.drivers.lldp import parse_lldp_neighbors

    vecinos = parse_lldp_neighbors(SALIDA_LLDPCLI)
    assert len(vecinos) == 1
    assert vecinos[0].remote_hostname == "CORE-CISCO-01"
    assert vecinos[0].local_interface == "eth0"
    assert vecinos[0].remote_interface == "GigabitEthernet1/0/25"
    assert vecinos[0].protocol.value == "lldp"


def test_lldp_el_protocolo_se_deduce_del_bloque_y_no_de_la_cabecera():
    from backend.drivers.lldp import parse_lldp_neighbors

    salida = "! show lldp neighbors detail\n" + BLOQUE_CDP
    vecinos = parse_lldp_neighbors(salida)
    assert [v.protocol.value for v in vecinos] == ["cdp", "cdp"]


def test_lldp_el_laboratorio_conserva_los_vecinos_por_equipo():
    from backend.drivers.lldp import parse_lldp_neighbors
    from backend.mock_lab.loader import get_output

    vecinos = parse_lldp_neighbors(get_output("CORE-CISCO-01", "neighbors"))
    assert len(vecinos) == 4
    assert [v.protocol.value for v in vecinos] == ["lldp", "lldp", "cdp", "lldp"]


# ----------------------------------------------------------------------
# Community SNMP
# ----------------------------------------------------------------------
@pytest.mark.parametrize(
    "linea",
    [
        "snmp-server community public",
        "snmp-agent community read public",
        "snmp community private",
        "snmp-server community S3cr3t RO",
    ],
)
def test_deteccion_de_community_sin_copiar_el_valor(linea):
    from backend.drivers.base import scan_snmp_community

    presente, debil = scan_snmp_community(linea)
    assert presente is True
    assert isinstance(debil, bool)


def test_community_larga_no_se_marca_debil():
    from backend.drivers.base import scan_snmp_community

    presente, debil = scan_snmp_community("snmp-server community 8Xk2mQ9vLp4Zr7Wc")
    assert presente is True
    assert debil is False


def test_community_debil_detectada_en_el_equipo_del_laboratorio():
    snapshot = _collect("DIST-HUAWEI-01")
    assert snapshot.device.snmp_community_present is True
    assert snapshot.device.snmp_community_weak is True
    assert "public" not in snapshot.device.raw_config


def test_collect_no_copia_el_valor_de_la_community_al_modelo(monkeypatch):
    from backend.mock_lab import loader

    original = loader.get_output
    community = "8Xk2mQ9vLp4Zr7Wc"

    def fake(device_id, key, required=True):
        if key == "config":
            return f"snmp-server community {community}\n"
        return original(device_id, key, required=required)

    monkeypatch.setattr(loader, "get_output", fake)
    snapshot = _collect("CORE-CISCO-01")
    assert snapshot.device.snmp_community_present is True
    assert snapshot.device.snmp_community_weak is False
    assert community not in snapshot.device.raw_config


def test_fortinet_detecta_la_community_en_su_bloque_propio():
    from backend.drivers.registry import get_driver

    config = """config system snmp community
    edit 1
        set name "public"
        set community "public"
    next
end
"""
    presente, debil = get_driver("fortinet").detect_snmp_community(config)
    assert presente is True
    assert debil is True


# ----------------------------------------------------------------------
# Politicas de firewall
# ----------------------------------------------------------------------
def test_fortinet_parsea_las_direcciones_de_la_politica():
    snapshot = _collect("FW-EDGE-FORTI01")
    assert len(snapshot.firewall_policies) == 2
    any_any = snapshot.firewall_policies[0]
    assert any_any.srcaddr == "all"
    assert any_any.dstaddr == "all"
    assert any_any.srcintf == "any"
    assert any_any.dstintf == "any"
    assert any_any.src == "any"
    assert any_any.dst == "any"
    admin_wan = snapshot.firewall_policies[1]
    assert admin_wan.dstintf == "wan1"
    assert admin_wan.srcaddr == "all"


def test_fortinet_parsea_las_direcciones_desde_el_texto_de_configuracion():
    from backend.drivers.registry import get_driver

    texto = """config firewall policy
    edit 1
        set name "any-any"
        set srcintf "any"
        set dstintf "any"
        set srcaddr "all"
        set dstaddr "all"
        set action "accept"
        set schedule "always"
        set service "ALL"
    next
end
"""
    politicas = get_driver("fortinet").parse_firewall_policies(texto)
    assert len(politicas) == 1
    politica = politicas[0]
    assert politica.srcaddr == "all"
    assert politica.dstaddr == "all"
    assert politica.srcintf == "any"
    assert politica.dstintf == "any"


# ----------------------------------------------------------------------
# Linux en modo real
# ----------------------------------------------------------------------
def test_los_comandos_del_driver_linux_pasan_la_politica_de_solo_lectura():
    from backend.core.safety import check_cli
    from backend.drivers.linux import LinuxDriver

    for comando in LinuxDriver.cli_commands:
        assert check_cli("linux", comando) == comando


def test_los_comandos_de_escritura_de_linux_siguen_bloqueados():
    from backend.core.safety import SafetyError, check_cli

    with pytest.raises(SafetyError):
        check_cli("linux", "ip route add 10.0.0.0/8 via 192.0.2.1")


def test_linux_parsea_el_formato_real_de_ip_brief_address():
    from backend.drivers.linux import LinuxDriver

    salida = """lo               UNKNOWN        127.0.0.1/32 ::1/128
eth0             UP             192.0.2.10/24
eth1             DOWN           198.51.100.5/24
"""
    interfaces = {i.name: i for i in LinuxDriver().parse_interfaces(salida)}
    assert set(interfaces) == {"lo", "eth0", "eth1"}
    assert interfaces["eth0"].ip_address == "192.0.2.10"
    assert interfaces["eth0"].prefix_len == 24
    assert interfaces["eth0"].is_up is True
    assert interfaces["eth1"].is_up is False
    assert interfaces["lo"].ip_address == "127.0.0.1"


def test_linux_parsea_el_formato_real_de_ip_link_show():
    from backend.drivers.linux import LinuxDriver

    salida = """1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP mode DEFAULT group default qlen 1000
    link/ether 00:11:22:33:44:55 brd ff:ff:ff:ff:ff:ff
3: eth1: <BROADCAST,MULTICAST> mtu 1500 qdisc fq_codel state DOWN mode DEFAULT group default qlen 1000
    link/ether 00:11:22:33:44:66 brd ff:ff:ff:ff:ff:ff
"""
    interfaces = {i.name: i for i in LinuxDriver().parse_interfaces(salida)}
    assert set(interfaces) == {"lo", "eth0", "eth1"}
    assert interfaces["eth0"].mtu == 1500
    assert interfaces["eth0"].is_up is True
    assert interfaces["eth1"].mtu == 1500
    assert interfaces["eth1"].is_up is False


def test_linux_usa_las_salidas_de_ip_en_modo_real():
    from backend.drivers.linux import LinuxDriver

    driver = LinuxDriver()
    salidas = {
        "uname -a": "Linux host 6.8.0 #1 SMP",
        "ip -brief address": "eth0 UP 192.0.2.10/24",
        "ip link show": "2: eth0: <UP> mtu 1500 state UP",
        "lldpcli show neighbors": "",
    }
    interfaces = driver.parse_interfaces(driver._interface_source(salidas, ""))
    assert [i.name for i in interfaces] == ["eth0"]
    assert interfaces[0].ip_address == "192.0.2.10"


# ----------------------------------------------------------------------
# Validacion de la salida de version
# ----------------------------------------------------------------------
def test_version_no_legible_deja_el_equipo_en_error(monkeypatch):
    from backend.mock_lab import loader

    original = loader.get_output

    def fake(device_id, key, required=True):
        if key == "version":
            return "% Permission denied"
        return original(device_id, key, required=required)

    monkeypatch.setattr(loader, "get_output", fake)
    snapshot = _collect("CORE-CISCO-01")
    assert snapshot.device.status == "error"
    assert snapshot.device.error_kind == "version_unreadable"


def test_el_laboratorio_no_deja_ningun_equipo_en_error():
    for device_id in EXPECTED:
        snapshot = _collect(device_id)
        assert snapshot.device.status == "ok"
        assert snapshot.device.error_kind is None



# ----------------------------------------------------------------------
# Despacho por metodo de transporte (T11.2)
# ----------------------------------------------------------------------
class SesionSshContadora:
    """Doble de SafeSshSession: cuenta conexiones y registra los comandos."""

    conexiones: list[dict] = []
    comandos: list[str] = []

    def __init__(self, **kwargs) -> None:
        type(self).conexiones.append(kwargs)

    def __enter__(self):
        return self

    def __exit__(self, *_exc) -> None:
        return None

    def run(self, comando: str) -> str:
        type(self).comandos.append(comando)
        return f"salida de {comando}"


def _spec_real(metodo: str = "ssh", puerto: int = 22) -> DeviceSpec:
    """Equipo real simulado, con el metodo de transporte declarado."""
    return DeviceSpec(
        id="EQ-TEST",
        vendor="cisco",
        host="10.0.0.1",
        port=puerto,
        method=metodo,
        username="admin",
        password="secreto",
        mode="real",
    )


def test_run_cli_una_sesion_ssh_para_varios_comandos(monkeypatch):
    """Un equipo, N comandos: una sola sesion SSH y las mismas salidas."""
    SesionSshContadora.conexiones = []
    SesionSshContadora.comandos = []
    monkeypatch.setattr(
        "backend.drivers.transports.ssh.SafeSshSession", SesionSshContadora
    )

    driver = get_driver("cisco")
    comandos = ["show version", "show running-config", "show interfaces status"]
    salidas = driver.run_cli(_spec_real("ssh"), comandos)

    assert len(SesionSshContadora.conexiones) == 1, "una sesion por equipo, no por comando"
    assert SesionSshContadora.comandos == comandos
    assert list(salidas) == comandos
    assert salidas["show version"] == "salida de show version"


def test_run_cli_con_restapi_no_abre_ninguna_sesion_ssh(monkeypatch):
    """Un puerto de API nunca recibe una sesion SSH."""

    class SesionProhibida:
        def __init__(self, *args, **kwargs):
            raise AssertionError("no se debe abrir una sesion SSH")

    class ClienteRestDoble:
        """Doble de SafeHttpClient: registra las peticiones y devuelve texto."""

        peticiones: list[str] = []

        def __init__(self, base_url: str, token: str = "", verify: bool = True, **kwargs):
            self.base_url = base_url
            self.token = token
            self.verify = verify

        def __enter__(self):
            return self

        def __exit__(self, *_exc) -> None:
            return None

        def get(self, ruta: str, params=None):
            type(self).peticiones.append(ruta)
            return {"ruta": ruta}

    ClienteRestDoble.peticiones = []
    monkeypatch.setattr(
        "backend.drivers.transports.ssh.SafeSshSession", SesionProhibida
    )
    monkeypatch.setattr(
        "backend.drivers.transports.rest.SafeHttpClient", ClienteRestDoble
    )

    driver = get_driver("cisco")
    spec = _spec_real("restapi", puerto=443)
    spec.extra = {"verify_ssl": False}
    salidas = driver.run_cli(spec, ["/api/v2/monitor/system/status"])

    assert ClienteRestDoble.peticiones == ["/api/v2/monitor/system/status"]
    assert salidas["/api/v2/monitor/system/status"]


def test_run_cli_con_netconf_no_abre_ninguna_sesion_ssh(monkeypatch):
    """NETCONF tampoco se sustituye por SSH, aunque el puerto sea 22."""

    class SesionProhibida:
        def __init__(self, *args, **kwargs):
            raise AssertionError("no se debe abrir una sesion SSH")

    class SesionNetconfDoble:
        def __init__(self, **kwargs) -> None:
            self.kwargs = kwargs

        def __enter__(self):
            return self

        def __exit__(self, *_exc) -> None:
            return None

        def get_config(self, filter=None, source="running"):
            return "<config/>"

    monkeypatch.setattr(
        "backend.drivers.transports.ssh.SafeSshSession", SesionProhibida
    )
    monkeypatch.setattr(
        "backend.drivers.transports.netconf.SafeNetconfSession", SesionNetconfDoble
    )

    driver = get_driver("huawei")
    salidas = driver.run_cli(_spec_real("netconf", puerto=22), ["get-config"])

    assert salidas["get-config"] == "<config/>"


def test_un_metodo_no_soportado_no_intenta_ningun_transporte():
    """Un metodo desconocido se rechaza antes de tocar la red."""
    from backend.core.safety import UnsupportedMethodError

    driver = get_driver("cisco")
    with pytest.raises(UnsupportedMethodError) as excinfo:
        driver.run_cli(_spec_real("telnet"), ["show version"])

    assert "telnet" in str(excinfo.value)
    assert excinfo.value.method == "telnet"
    assert excinfo.value.device_id == "EQ-TEST"


def test_el_metodo_del_inventario_llega_al_transporte(monkeypatch):
    """verify_ssl y netmiko_device_type viajan desde spec.extra."""
    SesionSshContadora.conexiones = []
    monkeypatch.setattr(
        "backend.drivers.transports.ssh.SafeSshSession", SesionSshContadora
    )

    spec = _spec_real("ssh")
    spec.extra = {"netmiko_device_type": "cisco_xe"}
    get_driver("cisco").run_cli(spec, ["show version"])

    argumentos = SesionSshContadora.conexiones[0]
    assert argumentos["device_type"] == "cisco_xe"
    assert argumentos["host"] == "10.0.0.1"
    assert argumentos["port"] == 22
