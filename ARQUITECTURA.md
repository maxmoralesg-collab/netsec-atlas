# ARQUITECTURA — NetSec Atlas

## 1. Vista general

~~~
Navegador (127.0.0.1:8000)
   |  GET /api/topology, /api/devices/{device_id}, /api/alerts
   |  POST /api/scan, /api/copilot/analyze
   v
FastAPI (backend/api)  -- middleware de seguridad, errores semanticos
   |
   v
Scanner (backend/engine/scanner.py)
   |  por cada equipo del inventario
   v
BaseDeviceDriver (backend/drivers) -- capa 1: safety.check_cli
   |  API nativa / NETCONF / SSH
   v
Transportes seguros (backend/drivers/transports) -- capa 2: solo GET, NETCONF get/get-config
   |
   v
Dispositivo real  (o mock_lab en modo simulacion)
   |
   v
Parsers por familia -> Device / Interface / Neighbor / FirewallPolicy
   |
   +--> topology_builder -> TopologyGraph
   +--> auditor (5 analizadores) -> Finding
   +--> cve_checker -> CVEAlert
   |
   v
storage (SQLite) -> snapshot
   |
   v
API -> Frontend (Cytoscape.js + inspector + copiloto)
~~~

Regla de separacion importante: la politica de solo lectura aplica unicamente al trafico
saliente hacia dispositivos. Las rutas POST propias de la API (escaneo y copiloto) son
peticiones entrantes del navegador y no pasan por la allowlist de comandos.

## 2. Modelo de datos normalizado

### Device
| Campo | Tipo | Descripcion |
|---|---|---|
| id | str | Identificador estable del activo (ej. CORE-CISCO-01) |
| hostname | str | Nombre reportado por el equipo |
| vendor | enum | cisco, fortinet, huawei, aruba, mikrotik, paloalto, linux |
| model | str | Modelo comercial |
| os_name | str | Nombre de la plataforma (IOS-XE, FortiOS, VRP, AOS-CX, RouterOS) |
| os_version | str | Version tal cual la reporta el equipo |
| role | enum | firewall, router, core_switch, distribution_switch, access_switch, branch_router, server, host, cloud |
| mgmt_ip | str | IP de gestion |
| site | str | Sitio logico |
| serial | str | Numero de serie si el equipo lo expone |
| source_mode | enum | mock_lab o real |
| raw_config | str | Configuracion **sanitizada** de secretos |

### Interface
| Campo | Tipo | Descripcion |
|---|---|---|
| device_id | str | Dueño de la interfaz |
| name | str | Nombre nativo (Gi1/0/24, XGE1/0/24, 1/1/49, ether1) |
| alias | str | Description configurada |
| mode | enum | access, trunk, routed, bridge, unknown |
| native_vlan | int | VLAN nativa o PVID |
| allowed_vlans | list[int] | VLANs permitidos en trunk |
| speed_mbps | int | Velocidad configurada |
| duplex | str | full, half o auto |
| mtu | int | MTU configurado |
| ip_address / prefix_len | str / int | Direccion IP si la interfaz es ruteada |
| is_up | bool | Estado administrativo |
| stp_enabled | bool | Participa en STP |
| bpdu_guard | bool | Proteccion BPDU activa |
| loop_protect | bool | loop-protect activo |
| description | str | Descripcion libre |

### Neighbor
Vecino reportado por el equipo: local_device_id, local_interface, remote_hostname,
remote_ip, remote_interface, protocol (lldp, cdp, mndp, ospf), raw.

### Link
id, a_device_id, a_interface, b_device_id, b_interface, layer (L2 o L3),
discovery_protocol, up, speed_mbps, mtu_a, mtu_b, vlan_native_a, vlan_native_b, notes.
La clave canonica de deduplicacion es el par ordenado de (equipo, interfaz).

### FirewallPolicy
device_id, policy_id, name, src, dst, action, service, schedule, utm_enabled,
ips_enabled, log_enabled, nat.

### Finding
id, category, severity, title, description, devices, link_id, evidence_cli,
evidence_lines (numero de linea y texto), remediation, reference, detected_at.

Categorias: incompatibility, loop, cli_hardening, firewall_policy, cve_update.
El filtro de /api/alerts es excluyente: cli_hardening no devuelve hallazgos de
firewall_policy.

### CVEAlert
cve_id, vendor, product, severity, cvss, affected_version, fixed_version,
known_exploited (KEV), summary, url, source (seed o nvd), detected_at.

### TopologyGraph
nodes, edges, findings, cve_alerts, generated_at, snapshot_id, mode,
stats (nodes, links, findings, critical).

### DeviceService y DeviceInfrastructure

Cada equipo puede declarar **los servicios que levanta** y **la infraestructura
que lo sostiene**. Son datos declarativos: vienen del inventario y la
plataforma no los deduce ni los sondea (no abre puertos ni lista procesos).

| DeviceService | Tipo | Descripcion |
|---|---|---|
| name | str | Nombre del servicio (obligatorio y unico dentro del equipo) |
| port | int | None | Puerto de escucha (1-65535) |
| protocol | str | tcp, udp, https, ssh, netconf... |
| description | str | Que hace y para que se usa |
| exposure | enum | wan, dmz, lan, internal, unknown |
| critical | bool | Si el servicio es critico para el negocio |
| owner | str | Equipo o persona responsable |

| DeviceInfrastructure | Tipo | Descripcion |
|---|---|---|
| platform | str | Tecnologia que lo hospeda (vmware, kvm, cloud, appliance) |
| platform_detail | str | Version y cluster de la plataforma |
| os | str | Sistema operativo declarado |
| os_detail | str | Version del sistema |
| hosting | str | Datacenter o sede del que cuelga |
| location | str | Posicion fisica (rack, sala, U) |
| provider | str | Quien lo hospeda |
| notes | str | Notas libres |

El modelo `Device` lleva los dos: `services` (lista) e `infrastructure`
(objeto). El parseo y la validacion viven en `backend/core/services.py`; el
inventario es la fuente de verdad y un servicio mal declarado rechaza el
inventario entero con un mensaje que nombra el equipo y el servicio.

### Evento de seguridad

| Campo | Tipo | Descripcion |
|---|---|---|
| ts | str | Marca de tiempo UTC (ISO 8601) |
| kind | enum | session (accion del operador), error (fallo con correlacion) o security (alerta) |
| action | str | Nombre de la accion (scan.requested, alert.raised, ...) |
| host | str | Nombre del servidor donde corre la plataforma |
| app | str | Identificador de la aplicacion (netsec-atlas) |
| severity | str | ERROR para fallos; severidad del hallazgo en las alertas |
| ... | varios | Campos del contexto, recortados y con los secretos enmascarados |

El registro vive en `backend/core/events.py`: escribe una linea JSON por evento en
`NETSEC_EVENT_LOG` (con rotacion por tamano) y, si se configura, entrega el evento a
syslog (UDP, RFC 5424) o a un webhook SIEM. Un colector caido nunca interrumpe la
aplicacion y se avisa una sola vez por destino.

---

## 3. Flujo de un escaneo

1. POST /api/scan valida el payload y toma el lock de escaneo (single-flight).
2. El Scanner resuelve el inventario: mock_lab (por defecto) o archivo YAML/JSON.
3. Por cada equipo se elige metodo: API nativa, NETCONF, luego SSH. Cada comando pasa por
   safety.check_cli y cada peticion HTTP por SafeHttpClient.
4. Los parsers normalizan version, config, interfaces, vecinos y politicas de firewall.
5. La configuracion se sanitiza de secretos antes de salir del driver.
6. topology_builder correlaciona vecinos reciprocos y arma el grafo.
7. auditor ejecuta los 5 analizadores; cve_checker agrega alertas de CVE.
8. storage persiste el snapshot. Un equipo con fallo se marca error y el snapshot queda
   partial sin invalidar el resto.

## 4. Contrato de API

| Metodo | Ruta | Respuesta |
|---|---|---|
| GET | /api/health | estado, modo, conteos del ultimo snapshot |
| GET | /api/topology | TopologyGraph completo |
| GET | /api/devices | listado resumido |
| GET | /api/devices/{device_id} | ficha completa del equipo |
| POST | /api/scan | lanza el escaneo (mode, force, async) |
| GET | /api/alerts | filtros severity, category, device_id, link_id |
| GET | /api/snapshots | historial |
| GET | /api/drift | diff entre dos snapshots (from, to) |
| GET | /api/report/snapshots | snapshots con su fecha, para elegir la comparacion |
| GET | /api/report/trend | tendencia entre dos snapshots, con el detalle |
| POST | /api/copilot/analyze | diagnostico (question, device_id, finding_id) |
| GET | /api/events | bitacora de eventos (kind, limit) y contadores por familia |

Errores: 400 parametro invalido, 404 recurso inexistente, 422 body invalido, 500 generico
sin trazas (el correlation id se registra en el servidor).

### 4.1 Versionado del contrato

El contrato tiene version: `GET /api/health` expone `api_version` y toda respuesta
de la API lleva la cabecera `X-API-Version`. El prefijo `/api/v1` es un **alias**
implementado por middleware (`/api/v1/...` se reescribe a `/api/...` antes del
enrutado), de modo que las rutas `/api/...` siguen siendo validas: un cliente puede
fijarse a la version sin romper a los que ya usan el contrato anterior.

### 4.2 Arranque en un servidor

El arranque comprueba el TLS antes de aceptar trafico: con `NETSEC_REQUIRE_TLS=1` o
con el TLS a medias el proceso **aborta**, y si se enlaza fuera de bucle local sin TLS
registra un WARNING con la orden exacta de arranque. Las rutas de la base de datos y
del inventario se resuelven contra `PROJECT_ROOT`, no contra el directorio de trabajo.

### 4.3 Informes y tendencia

El informe y la tendencia se construyen en tres modulos y se exponen en uno:

- `backend/api/report_data.py` lee el historico (snapshots, equipos, hallazgos,
  avisos de CVE) y lo normaliza. No genera HTML ni responde a peticiones.
- `backend/api/report_html.py` genera el **informe HTML autocontenido**: un solo
  fichero con el CSS embebido, ni un CDN, ni scripts, ni fuentes remotas. Se
  imprime a PDF desde el navegador.
- `backend/api/report_trend.py` compara dos snapshots sobre el drift que ya
  calcula `Storage.drift` y lo enriquece con el detalle de interfaces, enlaces
  y hallazgos.
- `backend/api/routes_report.py` solo expone `/api/report/snapshots` y
  `/api/report/trend`.

El informe solo lee el historico guardado: no hace falta red ni hardware para
generarlo, y la remediacion que propone es texto para el operador.

### 4.4 Servicios e infraestructura

El inventario puede declarar, por equipo, los servicios que levanta y la
infraestructura que lo sostiene. El camino completo es:

```
inventory.yaml -> load_inventory -> DeviceSpec -> DriverBase.collect -> Device
                                          -> Storage (columnas services e infrastructure)
                                          -> /api/devices/{id} -> pestana del inspector
                                          -> informe HTML
```

El esquema de la base sube a **v2** con las columnas `services` e
`infrastructure` de la tabla `devices`: una base ya desplegada se migra sin
perder datos y los snapshots antiguos se pueden volver a informar.

Control de acceso: las rutas POST (/api/scan y /api/copilot/analyze) exigen la cookie
de sesion del navegador (HttpOnly, SameSite=Strict) o el token de API en la cabecera
X-NetSec-Token. Las peticiones que modifican estado llegan con un Origin que se compara
con los del propio servidor (tomados del scope de la conexion, no de la cabecera Host)
y con Sec-Fetch-Site: same-origin. El Host queda acotado a los nombres locales. El
inventario se toma siempre del servidor (NETSEC_INVENTORY), dentro de
NETSEC_INVENTORY_DIR, y sus hosts deben caer en NETSEC_ALLOWED_SUBNETS.

Cabeceras de seguridad: CSP restrictiva (default-src self, script-src self, style-src self,
img-src self data:, connect-src self, frame-ancestors none, base-uri none),
X-Content-Type-Options nosniff, X-Frame-Options DENY, Referrer-Policy no-referrer,
Permissions-Policy restrictiva. Sin CORS abierto: la app es same-origin y los POST validan
el header Origin.

## 5. Persistencia

SQLite con WAL. Tablas: snapshots, devices, interfaces, neighbors, links,
firewall_policies, configs, findings, cve_alerts, cve_cache, advisories.
Cada tabla de datos lleva snapshot_id, lo que permite comparar dos escaneos y calcular
config drift (hash de config por linea, interfaces y enlaces, findings nuevos y resueltos).

### 5.1 Versionado del esquema

El esquema esta versionado con `PRAGMA user_version`:

| Version | Contenido |
|---|---|
| 0 | Esquema base (schema.sql). Es el estado de las bases creadas hasta la Fase 11. |
| 1 | Indices de consultas de snapshot (`findings`, `cve_alerts`, `neighbors`, `firewall_policies`, `links`) y las columnas `links.up` y `links.speed_mbps`. |
| 2 | Columnas `devices.services` y `devices.infrastructure`: los servicios declarados y la infraestructura de cada equipo (Fase 13). |

Al abrir una base con `user_version = 0` se ejecuta la migracion dentro de una
transaccion `BEGIN IMMEDIATE` y se deja una copia de seguridad `<db>.v0.bak`. La
migracion no borra ni reescribe datos: solo crea indices y columnas. La version
que entiende el codigo vive en `SCHEMA_VERSION` (`backend/db/storage.py`): los
scripts y los tests la consultan, no un numero escrito a mano.

### 5.2 Concurrencia y retencion

- Una conexion por operacion (`_read` / `_write`) con `busy_timeout`: un
  `save_snapshot` no bloquea las lecturas y una escritura espera en vez de fallar
  con "database is locked".
- La retencion (`NETSEC_SNAPSHOT_RETENTION`, 50 por defecto) purga en cascada los
  snapshots antiguos, con sus filas hijas, al guardar uno nuevo.
- `Storage.snapshot_payload(snapshot_id)` devuelve las nueve secciones de un
  snapshot (metadatos, equipos, interfaces, vecinos, enlaces, politicas, hallazgos,
  alertas y configuraciones) para poder reconstruir el grafo al arrancar.

## 6. Estado, concurrencia y fallos

- AppState mantiene el snapshot actual en memoria y el handle de SQLite.
- asyncio.Lock garantiza un solo escaneo activo; el segundo POST devuelve 409.
- El escaneo recorre los equipos en paralelo (`backend/engine/concurrency.py`):
  un semaforo acota los equipos simultaneos (`NETSEC_SCAN_CONCURRENCY`, 8 por
  defecto, 16 como tope) y cada driver, que es bloqueante, se ejecuta en un hilo
  aparte con `asyncio.to_thread`. El orden de los resultados y el contenido del
  grafo son los mismos que en el recorrido en serie.
- El arranque no re-esanea: restaura el ultimo snapshot guardado (`data_source:
  restaurado`). Solo escanea si no hay ninguno, y en el modo configurado.
- Escrituras SQLite bajo threading.Lock; lectura con check_same_thread=False.
- Uvicorn con 1 worker. Sin reload en Windows.
- Fallo por equipo: se captura, se clasifica (timeout, auth, protocol, safety_blocked) y el
  escaneo continua.
- Fallo de NVD: se degrada al seed local y la alerta declara source: seed.
- Fallo del LLM: el copiloto responde en modo determinista con degraded: true.

## 7. Safety harness

Denylist anclada al primer token (nunca por subcadena) para no bloquear lecturas legitimas
como show running-config, display current-configuration o /ip/route/print.
Allowlist por familia. Normalizacion con division por ; y | para impedir smuggling.
Transporte: SafeHttpClient acepta solo GET y HEAD; SafeNetconfSession solo get y
get-config; SSH revalida cada linea antes de enviarla.
El transporte lo elige el metodo declarado en el inventario (transports/dispatch.py):
una sesion SSH por equipo reutilizada para todos sus comandos, API REST o NETCONF
sin abrir nunca una sesion SSH, y un metodo no admitido se rechaza antes de conectar.
Sanitizador de secretos que conserva la clave y enmascara el valor con ***REDACTED***.
