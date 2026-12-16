"""Pruebas del safety harness: solo lectura estricta."""

from __future__ import annotations

import pytest

from backend.core.safety import (
    REDACTED,
    SafetyError,
    check_cli,
    check_http,
    sanitize_secrets,
)

WRITE_COMMANDS = [
    ("cisco", "conf t"),
    ("cisco", "configure terminal"),
    ("cisco", "configure"),
    ("cisco", "reload"),
    ("cisco", "reboot"),
    ("cisco", "write memory"),
    ("cisco", "copy running-config startup-config"),
    ("cisco", "erase startup-config"),
    ("cisco", "no ip domain-lookup"),
    ("cisco", "username admin privilege 15"),
    ("cisco", "interface GigabitEthernet1/0/1"),
    ("cisco", "router ospf 1"),
    ("cisco", "set foo"),
    ("cisco", "delete flash:config"),
    ("cisco", "clear counters"),
    ("cisco", "terminal length 0"),
    ("cisco", "debug ip packet"),
    ("huawei", "system-view"),
    ("huawei", "config system global"),
    ("huawei", "save"),
    ("huawei", "reboot"),
    ("huawei", "undo interface x"),
    ("huawei", "commit"),
    ("fortinet", "config system interface"),
    ("fortinet", "config firewall policy"),
    ("fortinet", "set system global hostname x"),
    ("fortinet", "execute set-entry x"),
    ("fortinet", "diagnose sys top-scute 5"),
    ("fortinet", "diagnose hardware deviceinfo nic X"),
    ("mikrotik", "/system/user/add"),
    ("mikrotik", "/system/user/set admin password=secret"),
    ("mikrotik", "/system/script/add source=x"),
    ("mikrotik", "/ip/firewall/filter/add chain=input action=accept"),
    ("mikrotik", "/ip/address/add address=1.1.1.1/24 interface=ether1"),
    ("mikrotik", "/export file=config.rsc"),
    ("mikrotik", "/tool/fetch url=http://x"),
    ("mikrotik", "/certificate/add"),
    ("mikrotik", "/interface/bridge/port/add interface=ether1"),
    ("aruba", "configure terminal"),
    ("aruba", "vlan 100"),
    ("aruba", "no vlan 10"),
    ("paloalto", "set deviceconfig"),
    ("paloalto", "delete rulebase security rules x"),
    ("paloalto", "commit"),
]


@pytest.mark.parametrize("vendor,command", WRITE_COMMANDS)
def test_comandos_de_escritura_bloqueados(vendor, command):
    with pytest.raises(SafetyError):
        check_cli(vendor, command)


READ_COMMANDS = [
    ("cisco", "show version"),
    ("cisco", "show running-config"),
    ("cisco", "show cdp neighbors detail"),
    ("cisco", "show lldp neighbors detail"),
    ("cisco", "show spanning-tree detail"),
    ("cisco", "show interfaces status"),
    ("cisco", "show ip route"),
    ("cisco", "show ip ospf neighbor"),
    ("cisco", "dir"),
    ("fortinet", "get system status"),
    ("fortinet", "show full-configuration"),
    ("fortinet", "get router info routing-table all"),
    ("fortinet", "diagnose lldprx neighbor summary"),
    ("fortinet", "show firewall policy"),
    ("huawei", "display version"),
    ("huawei", "display current-configuration"),
    ("huawei", "display lldp neighbor brief"),
    ("huawei", "display stp brief"),
    ("huawei", "display interface brief"),
    ("huawei", "display eth-trunk"),
    ("huawei", "display ip routing-table"),
    ("aruba", "show version"),
    ("aruba", "show running-config"),
    ("aruba", "show lldp neighbor-info detail"),
    ("aruba", "show spanning-tree detail"),
    ("aruba", "show interface brief"),
    ("aruba", "show vlan"),
    ("aruba", "show ip route"),
    ("mikrotik", "/system/resource/print"),
    ("mikrotik", "/export terse"),
    ("mikrotik", "/ip/neighbor/print detail"),
    ("mikrotik", "/interface/bridge/port/print"),
    ("mikrotik", "/ip/firewall/filter/print"),
    ("mikrotik", "/ip/route/print"),
]


@pytest.mark.parametrize("vendor,command", READ_COMMANDS)
def test_lecturas_permitidas(vendor, command):
    assert check_cli(vendor, command)


SMUGGLING = [
    ("cisco", "show version ; reload"),
    ("cisco", "show version | reload"),
    ("cisco", "show version;conf t"),
    ("huawei", "display version ; save"),
    ("fortinet", "get system status ; config system global"),
    ("mikrotik", "/ip/route/print ; /system/user/add"),
]


@pytest.mark.parametrize("vendor,command", SMUGGLING)
def test_smuggling_bloqueado(vendor, command):
    with pytest.raises(SafetyError):
        check_cli(vendor, command)


def test_comando_vacio_rechazado():
    with pytest.raises(SafetyError):
        check_cli("cisco", "   ")


def test_caracteres_de_control_rechazados():
    with pytest.raises(SafetyError):
        check_cli("cisco", "show version\nreload")


def test_comando_demasiado_largo_rechazado():
    with pytest.raises(SafetyError):
        check_cli("cisco", "show " + "a" * 600)


def test_vendor_no_soportado_rechazado():
    with pytest.raises(SafetyError):
        check_cli("juniper", "show version")


@pytest.mark.parametrize(
    "method", ["POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT"]
)
def test_metodos_http_bloqueados(method):
    with pytest.raises(SafetyError):
        check_http(method, "https://192.0.2.1/api/v2/monitor/system/status")


def test_get_permitido():
    assert check_http("GET", "https://192.0.2.1/api/v2/cmdb/system/interface")


def test_head_permitido():
    assert check_http("HEAD", "https://192.0.2.1/api/v2/cmdb/system/interface")


def test_url_invalida_rechazada():
    with pytest.raises(SafetyError):
        check_http("GET", "ftp://192.0.2.1/x")


def test_parametro_de_mutacion_bloqueado():
    with pytest.raises(SafetyError):
        check_http("GET", "https://192.0.2.1/api/v2/cmdb/firewall/policy?file=config")


def test_parametro_action_get_permitido():
    assert check_http("GET", "https://192.0.2.1/api/?type=config&action=get")


SECRET_LINES = [
    ("username admin password 7 070C285F4D06", "070C285F4D06"),
    ("snmp-server community public RO", "public"),
    ("snmp-agent community read public", "public"),
    ("set psksecret ENC aGVsbG8gd29ybGQ=", "aGVsbG8gd29ybGQ="),
    ('add password="SuperSecreto1" disabled=no', "SuperSecreto1"),
    ("wpa2-pre-shared-key=MiClaveSecreta", "MiClaveSecreta"),
    ("key-string MiSecreto", "MiSecreto"),
    ("authentication-key MiSecretoDeDominio", "MiSecretoDeDominio"),
]


@pytest.mark.parametrize("line,secret", SECRET_LINES)
def test_secrets_enmascarados(line, secret):
    result = sanitize_secrets(line)
    assert secret not in result, f"El secreto {secret} sobrevive al sanitizador"
    assert REDACTED in result


def test_secrets_de_mikrotik_enmascarados():
    config = 'add name=wifi password="clave123" wpa2-pre-shared-key="clave456"'
    result = sanitize_secrets(config)
    assert "clave123" not in result
    assert "clave456" not in result


def test_sanitizador_conserva_la_estructura():
    result = sanitize_secrets("interface GigabitEthernet1/0/1\n description UPLINK")
    assert "description UPLINK" in result
    assert "interface GigabitEthernet1/0/1" in result


def test_texto_vacio_no_falla():
    assert sanitize_secrets("") == ""
