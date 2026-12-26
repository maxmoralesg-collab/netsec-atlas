"""Plantillas de remediacion por fabricante.

El texto se muestra al operador para que lo ejecute manualmente: NetSec Atlas nunca
escribe en un dispositivo.
"""

from __future__ import annotations

DISCLAIMER = (
    "NetSec Atlas no ejecuta estos comandos: son una guia para aplicarlos manualmente "
    "con ventana de mantenimiento."
)

REMEDIATIONS: dict[str, dict[str, str]] = {
    "link.native_vlan_mismatch": {
        "cisco": "En el extremo Cisco alinear la VLAN nativa: switchport trunk native vlan {a_value} y luego verificar con show interfaces trunk.",
        "huawei": "En el extremo Huawei alinear la VLAN nativa: port trunk pvid vlan {b_value} y validar con display stp brief.",
        "aruba": "En el extremo Aruba alinear la VLAN nativa: vlan trunk native {a_value}.",
        "_default": "Alinear la VLAN nativa (PVID) en ambos extremos del enlace y verificar con los comandos de solo lectura del fabricante.",
    },
    "link.allowed_vlan_mismatch": {
        "_default": "Alinear la lista de VLANs permitidas del trunk en ambos extremos: solo los trunks deben declarar la misma lista.",
    },
    "link.mtu_mismatch": {
        "cisco": "Ajustar el MTU del lado Cisco: mtu {b_value} y validar el extremo con show interfaces.",
        "huawei": "Ajustar el MTU del lado Huawei: port mtu {a_value} y validar con display interface brief.",
        "_default": "Ajustar el MTU en ambos extremos del enlace y verificar la negociacion punto a punto.",
    },
    "link.speed_duplex_mismatch": {
        "_default": "Fijar velocidad y duplex de forma estatica e identica en ambos extremos y revisar la interfaz.",
    },
    "link.asymmetric_discovery": {
        "huawei": "Reactivar LLDP en la interfaz afectada con lldp enable y verificar con display lldp neighbor brief.",
        "_default": "Habilitar el protocolo de descubrimiento (LLDP) en el extremo que no reporta al vecino.",
    },
    "link.ospf_mismatch": {
        "cisco": "Igualar los timers y el area OSPF en ambos extremos: ip ospf timer hello {a_hello}, ip ospf timer dead {a_dead} y network ... area {a_area}.",
        "mikrotik": "Igualar los timers y el area OSPF: /routing ospf instance set hello-interval={b_hello}s dead-interval={b_dead}s area={b_area}.",
        "_default": "Igualar timers hello/dead y el area OSPF en ambos extremos.",
    },
    "link.subnet_mismatch": {
        "_default": "Corregir el direccionamiento para que ambos extremos compartan la misma subred o agregar una ruta summarizada.",
    },
    "stp.mode_conflict": {
        "cisco": "Unificar el modo STP: en el lado Cisco spanning-tree mode mst y en el Huawei stp mode mstp, con el region-id y el mapeo de VLANs coincidentes.",
        "huawei": "Unificar el modo STP: stp mode pvst en el lado Huawei o spanning-tree mode mst en el lado Cisco.",
        "_default": "Unificar el modo STP entre fabricantes (MSTP es el unico modo inter operable con PVST+).",
    },
    "stp.access_switch_is_root": {
        "_default": "Restituir la prioridad por defecto (32768) del switch de acceso y dejar el Root Bridge en el core.",
    },
    "stp.access_port_without_protection": {
        "cisco": "Proteger el puerto de acceso: spanning-tree portfast y spanning-tree bpduguard enable.",
        "aruba": "Proteger el puerto de acceso: spanning-tree portfast y spanning-tree bpdu-guard enable.",
        "huawei": "Proteger el puerto de acceso: stp edged-port enable y stp root-protection.",
        "_default": "Activar la proteccion de BPDU y la deteccion de loop en el puerto de acceso.",
    },
    "l2.cycle_without_blocked_port": {
        "_default": "Revisar el dominio L2: habilitar RPVST/MSTP de forma consistente y verificar que STP bloquee un puerto del ciclo.",
    },
    "cli.telnet_enabled": {
        "cisco": "Deshabilitar Telnet y usar SSH: line vty 0 15 / transport input ssh.",
        "_default": "Deshabilitar Telnet y habilitar SSH con autenticacion por clave.",
    },
    "cli.snmp_weak_community": {
        "huawei": "Migrar a SNMPv3: snmp-agent usm-user ... con autenticacion y cifrado, y eliminar la community en texto plano.",
        "cisco": "Migrar a SNMPv3: snmp-server group ... v3 auth priv y eliminar snmp-server community.",
        "_default": "Eliminar SNMP v1/v2c con community debil y migrar a SNMPv3.",
    },
    "cli.management_exposed_on_wan": {
        "mikrotik": "Restringir la administracion a la LAN: /ip service set winbox address=10.0.0.0/8 y /ip service set api address=10.0.0.0/8, y filtrar la regla input accept en la interfaz expuesta.",
        "_default": "Restringir los puertos de administracion a la red de gestion y filtrar la regla que los acepta en la interfaz expuesta.",
    },
    "cli.open_dns_resolver": {
        "mikrotik": "Cerrar el resolver abierto: /ip dns set allow-remote-requests=no.",
        "_default": "Deshabilitar la recursion DNS para clientes externos.",
    },
    "fw.any_any_policy": {
        "fortinet": "Reemplazar la politica any-any por reglas por zones con srcaddr y dstaddr explicitos (set srcaddr <red> y set dstaddr <red>), activar la inspeccion UTM/IPS (set utm-profile ...) y registrar el trafico.",
        "_default": "Eliminar la regla any-any, restringir origen y destino (srcaddr/dstaddr), segmentar por zonas y activar la inspeccion UTM/IPS.",
    },
    "fw.admin_exposed_on_wan": {
        "fortinet": "Restringir la administracion: set srcaddr <red-de-gestion> y set dstintf <interfaz-de-gestion> en la politica, y quitar los servicios HTTPS/SSH del puerto WAN.",
        "_default": "Limitar el acceso administrativo a la red de gestion (origen y destino permitidos) y bloquearlo en la interfaz WAN.",
    },
    "cve.vulnerable_or_outdated": {
        "_default": "Actualizar el firmware a la version recomendada y validar el proceso en ventana de mantenimiento.",
    },
}


def remediation_for(rule: str, vendor: str, context: dict | None = None) -> str:
    """Devuelve la guia de remediacion para una regla y un fabricante."""
    entry = REMEDIATIONS.get(rule, {})
    template = entry.get(vendor) or entry.get("_default") or (
        "Revisar la configuracion del equipo segun las buenas practicas del fabricante."
    )
    values = dict(context or {})
    try:
        body = template.format(**values)
    except (KeyError, IndexError, ValueError):
        body = template
    return f"{body}\n\n{DISCLAIMER}"
