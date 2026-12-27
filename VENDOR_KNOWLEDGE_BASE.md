# BASE DE CONOCIMIENTO MULTI-VENDOR — NetSec Atlas

Fuente de verdad del parseo por familia. Cada ficha describe comandos allowlisted, APIs
nativas, sintaxis de configuracion esperada y peculiaridades (quirks) que rompen los
parsers.

---

## 1. Cisco — IOS-XE / NX-OS

**Metodos**: RESTCONF, NETCONF (puerto 830, ncclient), fallback SSH (netmiko cisco_ios,
cisco_xe, ntc-templates).

**Comandos allowlisted**
- show version
- show running-config
- show cdp neighbors detail
- show lldp neighbors detail
- show spanning-tree detail
- show interfaces status
- show ip route
- show ip ospf neighbor

**RESTCONF**
- /restconf/data/ietf-interfaces:interfaces
- /restconf/data/native

**Sintaxis esperada (config)**
- interface GigabitEthernet1/0/24
- switchport trunk native vlan 1
- switchport trunk allowed vlan 1,10,20,30
- switchport mode trunk / access
- switchport access vlan 10
- no switchport (interfaz ruteada)
- speed 1000 / duplex full / mtu 1500
- ip address 198.51.100.1 255.255.255.252
- spanning-tree mode pvst, spanning-tree portfast, spanning-tree bpduguard enable
- spanning-tree vlan 10 priority 4096
- ip ospf timer hello 10 / ip ospf timer dead 40
- router ospf 1 / network ... area 0.0.0.10

**Quirks**
- Los secretos de tipo 7 aparecen como password 7 MASQUEHASH: el sanitizador debe enmascarar
  el hash completo, no solo el digito.
- snmp-server community VALOR RO expone credenciales en texto plano.
- CDP y LLDP pueden coexistir; un equipo sin lldp run solo es visible por CDP.
- En NX-OS la sintaxis de interfaces cambia a Ethernet1/1; el parser acepta ambos prefijos.

---

## 2. Fortinet — FortiOS 7.x

**Metodos**: REST API con Bearer Token de solo lectura, fallback SSH (netmiko fortinet).

**Endpoints allowlisted (GET)**
- /api/v2/cmdb/system/interface
- /api/v2/cmdb/firewall/policy
- /api/v2/monitor/system/status
- /api/v2/monitor/router/ipv4
- /api/v2/monitor/system/config/backup?scope=global

**Comandos allowlisted**
- get system status
- show full-configuration
- get router info routing-table all
- diagnose lldprx neighbor summary
- show firewall policy

**Sintaxis esperada (config)**
- config system interface / edit port1 / set ip 203.0.113.10 255.255.255.252
- set allowaccess ping https ssh
- config firewall policy / edit 1 / set srcintf any / set dstintf any / set action accept
- set utm-profile PERFIL y set ips-sensor SENSOR habilitan inspeccion UTM/IPS
- set schedule always

**Quirks**
- show full-configuration puede venir en JSON si se envia el header de formato; el parser
  acepta texto plano y JSON.
- El backup de configuracion (config/backup?scope=global) puede incluir secretos: el
  sanitizador es obligatorio antes de persistir.
- Los servicios de administracion por interfaz (allowaccess https, ping, ssh) definen la
  exposicion WAN.
- diagnose lldprx neighbor summary entrega chassis id, port e IP por vecino.

---

## 3. Huawei — VRP

**Metodos**: NETCONF/YANG (puerto 830, modelos huawei-* y openconfig-*), RESTCONF, fallback
SSH (netmiko huawei).

**Comandos allowlisted**
- display version
- display current-configuration
- display lldp neighbor brief
- display stp brief
- display interface brief
- display eth-trunk
- display ip routing-table

**Sintaxis esperada (config)**
- interface XGE1/0/24
- port link-type trunk
- port trunk allow-pass vlan 1 10 99 30
- port trunk pvid vlan 99
- port mtu 9000
- speed 1000 / duplex full
- stp mode mstp / rstp
- stp root-protection
- lldp disable (por interfaz)
- snmp-agent community read public

**Quirks**
- La VLAN nativa de trunk se llama pvid en VRP, no native vlan.
- El separador de VLANs es espacio, no coma.
- Los bloques terminan con # y pueden anidarse con return.
- La version declarada como VRP 8.180 corresponde a la plataforma V800 (V800R018C00); la
  serie S5735 opera en la practica con los trains V200R019 y V200R021. La discrepancia esta
  documentada a proposito: la version recomendada del advisory se referencia como
  V200R021C00SP1.
- display lldp neighbor brief devuelve una tabla con Interface, Neighbor ID, NE VLAN, TIME
  y TYPE.

---

## 4. HPE Aruba — AOS-CX / AOS-Switch

**Metodos**: AOS-CX REST API, fallback SSH (netmiko aruba_aoscx, hp_procurve).

**Endpoints allowlisted (GET)**
- /rest/v10.04/system/interfaces/%2A/lldp_neighbors?attributes=neighbor_info&depth=2
- /rest/v10.04/system/vlans

**Comandos allowlisted**
- show version
- show running-config
- show lldp neighbor-info detail
- show spanning-tree detail
- show interface brief
- show vlan
- show ip route

**Sintaxis esperada (config)**
- interface 1/1/49
- description TO-DIST-HUAWEI-01
- vlan trunk native 1
- vlan trunk allowed 1,10,20,30
- speed 1000 / duplex full / mtu 1500
- spanning-tree mode rstp
- spanning-tree bpdu-guard enable
- spanning-tree portfast

**Quirks**
- La configuracion es jerarquica: los subcomandos van indentados bajo interface.
- vlan trunk allowed acepta la forma 1,10,20 o 1-10,20; el parser normaliza a lista.
- El acceso se declara con vlan ID (no switchport access vlan).
- AOS-CX 10.10.0002 y anteriores son vulnerables a CVE-2022-23679 y familia.

---

## 5. MikroTik — RouterOS v7

**Metodos**: REST API sobre HTTPS desde el backend (proxy), fallback SSH (netmiko
mikrotik_routeros). El usuario debe tener policy read y rest-api.

**Endpoints allowlisted (GET)**
- /rest/system/resource
- /rest/ip/neighbor
- /rest/interface/bridge/port
- /rest/ip/firewall/filter
- /rest/ip/route

**Comandos allowlisted**
- /system/resource/print
- /export terse
- /ip/neighbor/print detail
- /interface/bridge/port/print
- /ip/firewall/filter/print
- /ip/route/print

**Sintaxis esperada (export terse)**
- /interface bridge / add name=bridge1 vlan-filtering=no
- /interface ethernet / add name=ether1 mtu=1500 advertise-speed=1Gbps
- /interface bridge port / add interface=ether2 bridge=bridge1 pvid=10
- /ip address / add address=203.0.113.11/30 interface=ether1
- /ip firewall filter / add chain=input action=accept protocol=tcp dst-port=8291,8728
  in-interface=ether1
- /ip service / add name=winbox disabled=no port=8291
- /ip dns / set allow-remote-requests=yes
- /routing ospf instance / add name=default-v2 area=0.0.0.0 hello-interval=30s
  dead-interval=120s

**Quirks**
- /export terse incluye secretos: password= y wpa2-pre-shared-key= deben quedar enmascarados.
- /export con file= escribe en disco: bloqueado por la politica de solo lectura.
- Los puertos de gestion (WinBox 8291, API 8728) son exposicion critica cuando hay una regla
  input accept en la interfaz WAN.
- RouterOS recibe CDP (por eso un Cisco lo ve en su tabla CDP) pero anuncia MNDP.
- allow-remote-requests=yes convierte al equipo en open resolver.

---

## 6. Extension: Palo Alto PAN-OS

Fuera de alcance funcional en esta entrega. backend/drivers/paloalto.py implementa el
contrato BaseDeviceDriver y esta registrado, pero no tiene transporte activo: ni API ni SSH.
Sirve como punto de extension para el siguiente ciclo.

**Comandos que se permitirian** (solo lectura): show system info, show config running,
show lldp neighbors, show interface all, show routing route.

**Endpoints que se permitirian** (GET):
- /api/?type=op&cmd=SHOWCMD
- /api/?type=config&action=get&xpath=/config

**Peculiaridades**: PAN-OS usa XPath con filtros y las claves de precompartido viven en XML
cifrado: el sanitizador debe cubrir pre-shared-key y encrypted-key.

---

## 7. Tabla de versiones recomendadas (advisories.json)

| Plataforma | Version del laboratorio | Version minima recomendada |
|---|---|---|
| FortiOS | 7.2.4 | 7.2.8 o superior del train 7.2 |
| RouterOS | 7.10 y 7.12 | 7.16.x (long term) |
| IOS-XE | 17.6.3 | 17.12.4 o superior |
| IOS (2960X) | 15.2 | 15.2(4)E o superior |
| AOS-CX | 10.10 | 10.13.10 o superior |
| Huawei VRP | 8.180 (V800R018C00) | V200R021C00SP1 o superior |

---

## 8. Semilla CVE con evidencia verificada

| CVE | CVSS | Producto | Rango | Nota |
|---|---|---|---|---|
| CVE-2024-21762 | 9.8 | Fortinet FortiOS | 7.2.0 a 7.2.6 | El laboratorio corre 7.2.4: vulnerable |
| CVE-2023-41570 | 5.3 | MikroTik RouterOS | 7.1 a 7.11 | 7.10 vulnerable; 7.12 fuera de rango |
| CVE-2022-23679 | 8.8 | Aruba AOS-CX | 10.10.0002 y menores | 10.10 vulnerable |
| CVE-2022-23680, CVE-2022-23681, CVE-2022-23682, CVE-2022-23684 | 8.8, 7.8, 7.8, 8.8 | Aruba AOS-CX | 10.10.0002 y menores | familia de fallos de AOS-CX |
| CVE-2021-29143 | 7.2 | Aruba AOS-CX | 10.04, 10.05, 10.06 anteriores a sus parches | 10.10 no afectado (caso negativo) |
| CVE-2023-20198 | 10.0 | Cisco IOS XE | Web UI con explotacion activa | Rango segun el advisory de Cisco |
| CVE-2024-47575 | 9.8 | Fortinet FortiOS | 7.2.0 a 7.2.4 | Confirmar contra el registro NVD vigente |

Regla: ninguna entrada se escribe en data/cve_seed.json sin pasar por
scripts/seed_cve_db.py (que consulta NVD 2.0) y scripts/verify_cve_seed.py (que revalida
el seed). Las entradas no verificables no entran al seed.


---

## 9. Usuario de solo lectura por familia (guia de produccion)

La allowlist del motor es la primera barrera; la segunda es el usuario con el que
la plataforma se conecta a cada equipo. Cada familia declara el usuario de otra
forma, pero el objetivo es el mismo: que ese usuario no pueda escribir ni aunque
al motor se le pidiera.

| Familia | Usuario | Como se declara | Puede | No puede |
|---|---|---|---|---|
| Cisco | netsec_atlas | `username netsec_atlas privilege 1 secret ...` | los comandos `show` que envia el motor | entrar en `configure terminal` o guardar la configuracion |
| Fortinet | netsec_atlas | accprofile `netsec-readonly` con permisos `read` y admin con `set accprofile netsec-readonly` | GET del API y CLI de lectura | cambiar el firewall, objetos o cuentas |
| Huawei | netsec_atlas | `local-user ... level 3` con `privilege level 3 command display` | los comandos `display` que envia el motor | `system-view` o cualquier cambio |
| Aruba | netsec_atlas | `manager user netsec_atlas` con `role network-operator` | show y REST de lectura | `configure` o `commit` |
| MikroTik | netsec_atlas | `group=read policy=read rest-api=yes` | REST y los `/print` que envia el motor | cambiar firewall, rutas o scripts |

El privilege 1 de Cisco es el nivel network-operator: ejecuta `show`, `show` de
configuracion y `show` de neighbours, y nada mas. El 15 (administracion completa)
queda descartado a proposito.

La fuente de verdad de esta tabla es `data/production_profiles.yaml`: la seccion 12
del README la reproduce y `tests/test_production_guide.py` comprueba que cada
comando que el motor envia pasa `check_cli` en su familia, que la lista coincide
con la del driver y que un comando de escritura sigue rechazado.

**PAN-OS queda fuera del rollout.** `backend/drivers/paloalto.py` esta registrado en
el motor pero no tiene transporte activo, asi que hoy no hay forma de leer un
firewall PAN-OS con la garantia de solo lectura que exige el despliegue. No se
documenta como si la hubiera: la familia aparece en `excluded_families` de
`data/production_profiles.yaml` y el piloto de la seccion 12.5 no la incluye.
