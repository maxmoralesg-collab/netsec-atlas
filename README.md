# NetSec Atlas

Plataforma de auditoria de red en modo **estrictamente solo lectura** para technicians e
ingenieros de redes y ciberseguridad en Chile.

NetSec Atlas se conecta a switches, routers y firewalls de **Cisco, Fortinet, Huawei,
HPE Aruba y MikroTik**, extrae su configuracion y estado operativo, construye un **mapa
grafico interactivo de la red completa** y detecta de forma automatica:

- Incompatibilidades de configuracion entre vecinos (VLANs, MTU, duplex, OSPF, subredes).
- Bucles L2 y L3 (conflictos PVST+/MSTP, Root Bridge mal configurado, ciclos sin bloqueo).
- Brechas de hardening CLI y de firewall (Telnet, SNMP debil, WinBox/API en WAN, any-any).
- CVEs que afectan al firmware instalado y **actualizaciones pendientes**.

Regla de oro: **la plataforma nunca escribe en un dispositivo**. Toda remediacion propuesta
se muestra como texto para que el operador la aplique manualmente.

---

## 1. Arranque rapido (modo laboratorio)

El modo laboratorio simula una red corporativa chilena de 9 equipos: las 5 marcas del Top-5,
mas un host Linux y un nodo cloud/ISP. Los hallazgos son deterministas y el laboratorio
arranca con 32 alertas (7 criticas) y 14 avisos de CVE. No requiere hardware ni red externa.

~~~
cd NetSec-Atlas
py -3.13 -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt -r requirements-dev.txt
.venv/Scripts/python -m pytest -q
.venv/Scripts/python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
~~~

Luego abre http://127.0.0.1:8000/ en el navegador. El mapa se dibuja solo: al arrancar, la
API ejecuta un escaneo del laboratorio si no existe un snapshot previo.

Si el puerto 8000 ya esta ocupado por otro servicio local, usa otro puerto:

~~~
.venv/Scripts/python -m uvicorn backend.main:app --host 127.0.0.1 --port 8010
~~~

o define NETSEC_PORT=8010 en el archivo .env. El puerto por defecto es 8000.

### Base local de CVEs

La semilla en data/cve_seed.json se genero consultando la API oficial NVD 2.0 y el catalogo
KEV de CISA. Para regenerarla o actualizarla (requiere internet):

~~~
.venv/Scripts/python scripts/seed_cve_db.py
.venv/Scripts/python scripts/verify_cve_seed.py
~~~

El resto de la aplicacion funciona sin internet.

---

## 2. Modo real: inventario con credenciales por variable de entorno

1. Copia el inventario de ejemplo:

~~~
Copy-Item inventory.example.yaml inventory.yaml
~~~

2. Define las credenciales **solo** en un archivo .env (ignorado por Git):

~~~
Copy-Item .env.example .env
~~~

   .env.example ya trae los nombres de variables reservadas para cada equipo:

~~~
NETSEC_DEV_FW01_USER=admin
NETSEC_DEV_FW01_PASS=<tu-valor>
NETSEC_DEV_CISCO01_USER=netadmin
NETSEC_DEV_CISCO01_PASS=<tu-valor>
~~~

3. Ajusta inventory.yaml con host, puerto y metodo de cada equipo:

~~~
devices:
  - id: CORE-CISCO-01
    vendor: cisco
    model: Catalyst 9300
    role: core_switch
    host: 198.51.100.11
    port: 22
    method: ssh                 # restapi | netconf | ssh
    netmiko_device_type: cisco_xe
    username_env: NETSEC_DEV_CISCO01_USER
    password_env: NETSEC_DEV_CISCO01_PASS
~~~

4. Define un token de API en el .env (recomendado: habilita el acceso desde scripts):

~~~
NETSEC_API_TOKEN=<valor-aleatorio-largo>
~~~

   Las rutas que modifican estado (escaneo y copiloto) exigen una sesion del
   navegador o este token. Sin el, la peticion responde 401.

5. Lanza el escaneo real:

~~~
$token = (Get-Content .env | Select-String '^NETSEC_API_TOKEN=').ToString().Split('=')[1]
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/scan -Method Post -ContentType 'application/json' -Headers @{ 'X-NetSec-Token' = $token } -Body '{"mode":"inventory","force":true}'
~~~

   El inventario se toma siempre del servidor (`NETSEC_INVENTORY`), nunca del
   cuerpo de la peticion: tiene que estar dentro de `NETSEC_INVENTORY_DIR` y sus
   hosts dentro de `NETSEC_ALLOWED_SUBNETS`.

Recomendaciones para el inventario real:

- Crea un usuario de solo lectura en cada equipo (Cisco: privilege 1-15 sin comandos de
  configuracion; Fortinet: perfil de solo lectura; Huawei: nivel 3; Aruba: rol de solo
  lectura; MikroTik: policy read + rest-api).
- El transporte SSH usa netmiko, NETCONF usa ncclient y las APIs nativas usan httpx con
  Bearer token. Todos pasan por la politica de solo lectura.
- Verifica TLS en produccion: deja verify_ssl en true y entrega el CA correcto.

---

## 3. Copiloto NetSec

El copiloto funciona en **modo determinista local** (sin key, sin red) y, si defines una
API key, usa el proveedor compatible con OpenAI que elijas:

~~~
LLM_API_KEY=sk-...
LLM_BASE_URL=https://api.openai.com/v1
LLM_MODEL=gpt-4o-mini
~~~

También funciona con DeepSeek (base https://api.deepseek.com/v1) y con MiniMax
(base https://api.minimax.chat/v1). El contexto que se envia al modelo ya viene
**sanitizado de secretos**, y las remediaciones que propone nunca se ejecutan: se
muestran para copia manual.

---

## 4. Que detecta (matriz de cobertura)

| Categoria | Detecciones |
|---|---|
| incompatibility | VLAN nativa y allowed-VLAN divergentes, MTU, velocidad/duplex, descubrimiento asimetrico, timers y area OSPF, subredes L3 inconsistentes |
| loop | Conflicto PVST+/MSTP, Root Bridge en switch de acceso, puertos de acceso sin bpdu-guard ni loop-protect, ciclos L2 sin puerto bloqueado |
| cli_hardening | Telnet, SNMP v1/v2c con community en claro, WinBox/API/REST expuestos en WAN, resolutor DNS abierto |
| firewall_policy | Politica any-any sin UTM/IPS, administracion expuesta hacia la WAN |
| cve_update | Match de version contra rangos CVE verificados en NVD, explotacion activa (KEV) y firmware pendiente |

---

## 5. API

| Metodo | Ruta | Descripcion |
|---|---|---|
| GET | /api/health | Estado, modo y conteos |
| GET | /api/topology | Grafo completo (nodos, enlaces, alertas, CVEs) |
| GET | /api/devices | Listado de equipos |
| GET | /api/devices/{device_id} | Ficha completa con config sanitizada, evidencias y remediacion |
| POST | /api/scan | Lanza el escaneo (mode mock_lab o inventory) |
| GET | /api/alerts | Filtros severity, category, device_id, link_id (excluyentes) |
| GET | /api/snapshots | Historial de escaneos |
| GET | /api/drift | Diferencias entre dos snapshots |
| GET | /api/report/snapshots | Snapshots disponibles con su fecha, para elegir la comparacion |
| GET | /api/report/trend | Tendencia entre dos snapshots, con el detalle de los cambios |
| GET | /api/events | Bitacora de eventos (kind, limit) y contadores por familia |
| POST | /api/copilot/analyze | Analisis contextualizado |

Documentacion interactiva: http://127.0.0.1:8000/api/docs
Esquema OpenAPI (JSON): http://127.0.0.1:8000/api/openapi.json

### 5.1 Versionado del contrato

- `GET /api/health` incluye el campo `api_version`.
- Toda respuesta de la API lleva la cabecera `X-API-Version`.
- Las rutas admiten el prefijo `/api/v1`: `/api/v1/topology` es exactamente lo
  mismo que `/api/topology`. El prefijo es un **alias**, no una ruta nueva: las
  rutas `/api/...` siguen siendo validas y no se rompen.

Las rutas **POST** exigen credencial: la cookie de sesion que el navegador recibe al
cargar la interfaz, o el token de API en la cabecera `X-NetSec-Token` para scripts.
El resto de rutas son de solo lectura y no requieren credencial.

---

## 6. Seguridad del motor

- **Doble enforcement**: allowlist por familia validada en el driver y transporte seguro que
  solo admite GET/HEAD hacia los equipos. El middleware HTTP no restringe metodos porque
  las rutas POST de la propia API son peticiones entrantes del navegador.
- **Denylist anclada** al primer token: nunca por subcadena, para no bloquear lecturas
  legitimas como show running-config o /ip/route/print.
- **Anti-smuggling**: los comandos se dividen por ; y | y cada segmento se valida por
  separado.
- **Sanitizado de secretos**: password, secret, pre-shared-key, community, PSK y hashes
  tipo 7 quedan como ***REDACTED*** antes de persistir, mostrar o enviar al LLM.
- **Cabeceras de seguridad** en la API: CSP restrictiva sin unsafe-inline, nosniff,
  frame-ancestors none y validacion del header Origin en los POST: una peticion que
  modifica estado y llega con un Origin distinto al del servidor se responde con 403.
- **CSP sin excepciones**: la unica hoja de estilos que inyecta Cytoscape
  (`.__________cytoscape_container { position: relative; }`) se autoriza con su hash
  sha256, nunca con 'unsafe-inline'.
- **XSS**: el frontend inserta todo dato dinamico con textContent o con el helper
  escapeHtml de frontend/js/api.js.

### 6.1 Control de acceso a la API

- **Sesion de navegador**: al cargar la interfaz, el servidor entrega una cookie
  `netsec_session` HttpOnly y SameSite=Strict. Las rutas POST la exigen. Al ser
  SameSite=Strict, el navegador no la envia a ningun otro sitio.
- **Token de API**: `NETSEC_API_TOKEN` en el .env habilita el acceso desde scripts
  con la cabecera `X-NetSec-Token` (comparacion en tiempo constante). El token no se
  publica en la pagina. Si no se define, las rutas POST solo aceptan la sesion del
  navegador.
- **Origenes permitidos**: el `Origin` se compara con los del propio servidor, tomados
  del scope de la conexion y nunca de la cabecera `Host` (que elige el cliente): un
  ataque de DNS rebinding no cuela. `Sec-Fetch-Site` debe ser `same-origin` y el
  `Host` queda acotado a los nombres locales.
- **Inventario confinado**: el archivo de inventario solo se lee del servidor, dentro
  de `NETSEC_INVENTORY_DIR`, y sus hosts deben caer en `NETSEC_ALLOWED_SUBNETS`. Los
  errores no devuelven rutas del sistema.
- **Frontera de confianza**: esta plataforma esta pensada para un operador local de
  confianza. El token protege frente a peticiones suplantadas desde otro sitio y
  frente al uso accidental desde scripts; no frente a un proceso local que pueda
  leer el `.env`. Para ese escenario, servir la API fuera del equipo requiere
  revisar el despliegue completo.

---

## 7. Estructura del proyecto

~~~
backend/core/        safety.py (allowlist), config.py, logging.py, versioning.py,
                     events.py (bus de eventos de seguridad)
backend/models/      schemas.py (modelo normalizado)
backend/drivers/     5 drivers + stub PAN-OS + transportes (rest, netconf, ssh)
backend/mock_lab/    topologia de 7 equipos y fixtures en sintaxis real
backend/engine/      scanner, topology_builder, auditor, 5 analizadores, cve_checker
backend/db/          storage.py y schema.sql (SQLite con WAL)
backend/api/         FastAPI: rutas, middleware de seguridad, manejo de errores
backend/copilot/     modo determinista y modo LLM BYOK
frontend/            index.html, css, js (ES Modules), vendor/cytoscape.min.js
                     js: main, api, map, inspector, alerts, copilot (front), icons,
                     inventory y panels (layout del workspace)
scripts/             seed_cve_db.py, verify_cve_seed.py, verify_frontend.py,
                     verify_interactions.py, verify_phase11.py, regenerate_golden.py,
                     benchmark.py, measure_transport_coverage.py, export_report.py,
                     cdp.py (cliente de Chrome DevTools Protocol)
tests/               suite pytest (636 casos, incluida la validacion del frontend)
tests/               golden/mock_lab_matrix.json (matriz de detecciones congelada)
data/                cve_seed.json (12 CVE verificadas contra NVD) y advisories.json
~~~

---

## 8. Verificacion visual

Levanta el servidor y comprueba la API:

~~~
.venv/Scripts/python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/health -TimeoutSec 3
~~~

La verificacion visual automatizada la hace `scripts/verify_frontend.py`: levanta la API
en un puerto libre, carga la interfaz en Chrome (o Edge) headless y compara los
atributos del panel de diagnostico con los que devuelve la API.

~~~
.venv/Scripts/python scripts/verify_frontend.py
.venv/Scripts/python scripts/verify_interactions.py
~~~

El primero falla si el frontend no arranca, si los conteos del DOM no coinciden con la API,
si el inspector no se abre al seleccionar un equipo o si la pestana de configuracion no se
renderiza. El segundo pulsa los controles con Chrome DevTools Protocol y comprueba que el
rail de secciones, el copiloto, el cierre del panel derecho, la barra del mapa, el buscador
con retardo, el re-escaneo del laboratorio y la vista de tendencia responden.

Los dos scripts son los mismos que ejecuta `tests/test_frontend.py`, asi que un arranque
roto o un control desconectado rompe la suite y no llega a produccion.

Para tomar capturas o depurar a mano se usa Chrome por CDP (DevTools Protocol). **Chrome
159 no acepta los targets de linea de comandos en el modo headless antiguo**
(`--dump-dom` y `--screenshot` fallan con "Multiple targets are not supported in headless
mode"); el modo actual es `--headless=new`:

~~~
chrome --headless=new --virtual-time-budget=12000 --dump-dom http://127.0.0.1:8000/
~~~

Estos son los atributos que el frontend expone para las aserciones automaticas:

| Elemento | Atributo | Valor esperado |
|---|---|---|
| #diagnostics | data-nodes | 9 |
| #diagnostics | data-links | 10 |
| #diagnostics | data-alerts | 32 |
| #diagnostics | data-errors | 0 |
| #diagnostics | data-ready | true |
| #diagnostics | data-icons | > 0 (iconos SVG compilados en base64) |
| #diagnostics | data-left-state | expanded o collapsed |
| #diagnostics | data-right-state | normal, wide o closed |
| #diagnostics | data-map-state | normal o full |
| #diagnostics | data-trend | numero de cambios entre los dos snapshots comparados |
| #inspector | data-inspector-open | true con ?select=ACC-CISCO-02 |
| #config-viewer | data-rendered | true con ?select=ACC-CISCO-02&tab=config |

Ultima ejecucion (Chrome 159.0.8154.58): 9 nodos, 10 enlaces, 32 alertas, 0 errores,
17 iconos en cache, 0 cambios en la comparacion de snapshots, sin excepciones de JavaScript
y sin avisos de CSP.

---

## 9. Alcance

- El modo real esta implementado (API nativa, NETCONF y SSH) pero **no fue validado contra
  hardware fisico**: la entrega certifica el modo mock_lab al 100%.
- Palo Alto PAN-OS queda como punto de extension (driver registrado, sin transporte).
- SNMPv3 no se implementa.
- El vendor `linux` y los roles `server`, `host` y `cloud` solo funcionan en el modo
  laboratorio: la politica de solo lectura todavia no cubre la familia `linux`.
- La remediacion es orientativa: el operador la valida antes de aplicarla.
---

## 10. Escala y persistencia

El despliegue previsto es un servidor dentro de la empresa con acceso a la red:
el escaneo tiene que caber en una jornada y la base de datos tiene que sobrevivir
al uso diario.

**Escaneo concurrente.** Los equipos se recorren en paralelo, con un tope de
equipos simultaneos (`NETSEC_SCAN_CONCURRENCY`, 8 por defecto y 16 como tope).
El trabajo de cada driver es bloqueante (SSH, REST o NETCONF) y se ejecuta en un
hilo aparte, de modo que el servidor sigue respondiendo mientras se recorre la
red. El resultado es identico al del recorrido en serie: mismos comandos por
equipo, mismo grafo y mismos hallazgos.

**Una sesion por equipo.** El transporte SSH abre la conexion una vez y la
reutiliza para todos los comandos de solo lectura del equipo, con tiempo de
espera de conexion configurable (`NETSEC_CONN_TIMEOUT`) y reintentos solo ante
fallo de red (`NETSEC_CONN_RETRIES`). Un comando de escritura se rechaza antes
del handshake: no se abre la conexion.

**Despacho por metodo.** El inventario declara el metodo de transporte de cada
equipo (`ssh`, `restapi`, `netconf`). Un metodo no admitido se rechaza con
**400** antes de escanear, y un equipo `restapi` en el puerto 443 nunca intenta
SSH. El inventario tambien declara `netmiko_device_type` y `verify_ssl`, y las
variables de entorno de credenciales tienen que existir: si falta alguna, el
error es rapido y nombra la variable que falta.

**Base de datos duradera.** El esquema esta versionado con `PRAGMA
user_version`: al abrir una base existente se migra sin perder datos (y se
deja una copia `.bak`). Los indices de `neighbors`, `firewall_policies`,
`cve_alerts`, `findings` y `links` hacen que las consultas de snapshot no
recorran la tabla entera, y la escritura usa una transaccion propia con
`busy_timeout`, de modo que un `save_snapshot` no bloquea las lecturas.
La retencion (`NETSEC_SNAPSHOT_RETENTION`, 50 snapshots) purga los antiguos en
cascada al guardar uno nuevo.

**Arranque sin re-escanear.** Si la base tiene un snapshot, el servidor restaura
el grafo y responde con el ultimo estado conocido sin tocar la red; solo escanea
cuando no hay ninguno, y lo hace en el modo configurado (`NETSEC_MODE`). El
endpoint `/api/health` informa del origen de los datos con `data_source`
(`restaurado`, `escaneado` o `ninguno`).

**Tiempos medidos.** `BENCHMARKS.md` recoge la medicion reproducible por
equipo y por comando, y el factor que aporta la concurrencia:

~~~
.venv/Scripts/python scripts/benchmark.py --write
~~~

---

## 11. Registro de eventos: bitacora para el servidor

Cuando NetSec Atlas se despliega en un servidor con acceso a la red, su actividad
tiene que poder salir del proceso: lo que hizo el operador, los errores y las
alertas de ciberseguridad quedan registrados y se pueden entregar a un SOC.

Tres familias de evento:

| Familia | Cuando se emite | Contenido |
|---|---|---|
| session | Accion del operador (escaneo lanzado o terminado, consulta al copiloto) | modo, resultado, credencial usada, cliente |
| error | Fallo con identificador de correlacion | descripcion del fallo y contexto, **sin traza interna** |
| security | Alerta de ciberseguridad por hallazgo | severidad, categoria, equipos afectados, remediacion |

Cada evento se escribe como una linea JSON en NETSEC_EVENT_LOG (por defecto
data/events.jsonl), con rotacion por tamano: al superar NETSEC_EVENT_LOG_MAX_MB
(20 MB por defecto) el fichero se renombra a .1 y se empieza uno nuevo, de modo
que el disco no crece sin limite.

Ademas del fichero, el evento puede enviarse a un colector:

- **Syslog** (UDP, RFC 5424) si se define NETSEC_SYSLOG_HOST y NETSEC_SYSLOG_PORT.
- **Webhook SIEM** (HTTP POST con Authorization: Bearer) si se define NETSEC_SIEM_URL
  y opcionalmente NETSEC_SIEM_TOKEN.

Reglas de funcionamiento:

- **Un colector caido no interrumpe la aplicacion**: si el syslog o el SIEM no
  responden, el fallo se registra una sola vez por destino (para no inundar el log)
  y la operacion continua.
- **Ningun secreto viaja en un evento**: las claves que contienen pass, secret,
  token o key se enmascaran como ***REDACTED***, y los textos largos se truncan.
- **Los eventos son de solo lectura para el operador**: el registro nunca modifica
  un dispositivo; describe lo observado y lo que el operador deberia hacer.

Consulta desde la API:

~~~
GET /api/events?kind=security&limit=50
~~~

Devuelve total, counters (eventos por familia) y events (del mas reciente al mas
antiguo). El endpoint /api/health incluye tambien los contadores.

~~~
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/events?kind=security | ConvertTo-Json
~~~
---

## 12. Guia de puesta en produccion

NetSec Atlas va a leer la red real desde un servidor dentro de la empresa. Antes de
conectar el primer equipo hay que responder a tres preguntas: **con que usuario se
conecta la plataforma, que permisos tiene ese usuario y como se revierte todo**.

> **La plataforma es estrictamente de solo lectura.** El motor no escribe en un
> dispositivo: toda orden sale por la allowlist de `backend/core/safety.py` y toda
> peticion HTTP sale por `SafeHttpClient`, que solo admite GET y HEAD. Eso es el
> codigo. **La barrera real son los permisos del usuario**: un `privilege 1` de
> Cisco o una `policy=read` de MikroTik no pueden escribir ni aunque el motor se
> lo pidiera. Por eso el usuario que se crea en cada equipo es la parte critica
> del despliegue, y por eso la guia empieza por ahi.

### 12.1 La fuente de verdad: data/production_profiles.yaml

Los comandos de esta guia no estan escritos a mano: viven en
`data/production_profiles.yaml`, un fichero de datos con un bloque por familia
(fabricante). Ese fichero es la fuente unica, esta seccion lo reproduce y
`tests/test_production_guide.py` comprueba que los dos no se separan.

| Familia | Transporte recomendado | Usuario | Privilegio |
|---|---|---|---|
| Cisco | ssh | netsec_atlas | privilege 1, solo comandos show |
| Fortinet | restapi | netsec_atlas | accprofile de solo lectura (permisos read) |
| Huawei | netconf | netsec_atlas | nivel 3 con autorizacion de comando display |
| Aruba | restapi | netsec_atlas | rol network-operator (lectura) |
| MikroTik | restapi | netsec_atlas | grupo read, policy=read, rest-api |

Para leer el fichero con Python (no hace falta ningun editor):

~~~
.venv/Scripts/python -c "import yaml;d=yaml.safe_load(open('data/production_profiles.yaml',encoding='utf-8'));[print(f,'->',v['transport'],'|',v['read_only_user'],'|',len(v['commands']),'comandos') for f,v in d['families'].items()]"
~~~

### 12.2 Dos tipos de comando: no se confunden

En toda la guia los bloques de codigo van marcados, y la marca es parte del
contrato:

- **[TECNICO]** lo aplica **una persona** con acceso de escritura al equipo, para
  preparar el equipo. **No pasan por `check_cli`**: `check_cli` valida
  unicamente lo que el motor va a enviar, y el motor nunca envia esto. Copiar un
  bloque [TECNICO] a una lista de comandos de la plataforma seria un error grave.
- **[NETSEC ATLAS]** lo envia **el motor** contra el equipo. **Todos pasan por
  `check_cli(vendor, comando)`** en su familia, y el test lo comprueba comando por
  comando. Si alguno no pasara, la guia estaria contradiciendo la politica de
  solo lectura del motor.

Las lecturas REST que el motor hace cuando el transporte es `restapi` no son
comandos de consola: son peticiones GET, y pasan por `check_http`.

### 12.3 Preparacion del equipo por familia (comandos del tecnico)

Cada bloque de este apartado es **[TECNICO]**: los aplica a mano un tecnico con
acceso de escritura. La contrasena se sustituye por `<CONTRASENA>` y nunca se
escribe en el inventario: el inventario referencia variables de entorno
(`NETSEC_DEV_<ID>_USER` y `NETSEC_DEV_<ID>_PASS`, ver `inventory.example.yaml`).

**Cisco (IOS-XE / NX-OS)**

~~~
enable
configure terminal
username netsec_atlas privilege 1 secret <CONTRASENA>
exit
write memory
show running-config | include netsec_atlas
~~~

El usuario queda en `privilege 1` (network-operator): puede leer, no puede entrar
en modo configuracion. Si la plataforma exige autorizacion por comando, se anaden
las lineas `username netsec_atlas command <n> <orden>` con la lista de la seccion
12.4.

**Fortinet (FortiOS 7.x)**

~~~
config system accprofile
edit netsec-readonly
set system status read
set system global read
set system interface read
set router read
set firewall read
set log read
next
end
config system admin
edit netsec_atlas
set accprofile netsec-readonly
set vdom *
next
end
~~~

El perfil `netsec-readonly` no tiene ningun permiso `write` ni `approve`: el
administrador `netsec_atlas` solo puede leer por la API y por la CLI.

**Huawei (VRP)**

~~~
system-view
aaa
local-user netsec_atlas password irreversible-cipher <CONTRASENA>
local-user netsec_atlas service-type ssh
local-user netsec_atlas level 3
local-user netsec_atlas privilege level 3 command display
quit
save
~~~

El nivel 3 (user) permite `display` y nada mas. El mismo usuario sirve para
NETCONF, porque NETCONF se transporta por encima de SSH.

**HPE Aruba (AOS-CX)**

~~~
manager user netsec_atlas
password <CONTRASENA>
role network-operator
exit
show configuration manager
~~~

El rol `network-operator` es de lectura: no tiene permisos de cambio ni de
commit.

**MikroTik (RouterOS 7)**

~~~
/user/add name=netsec_atlas group=read policy=read rest-api=yes password=<CONTRASENA>
/user/print detail where name=netsec_atlas
~~~

`policy=read` y `rest-api=yes`: el usuario solo puede consultar y no tiene
sesion de consola.

### 12.4 Comandos que ejecutara NetSec Atlas (pasan check_cli)

Estos son los comandos que el motor envia de verdad: son los que declara cada
driver y **todos pasan por `check_cli(vendor, comando)`** en su familia. El test
`tests/test_production_guide.py` lo verifica uno por uno, ademas de comprobar que
la lista coincide con la del driver y que un comando de escritura sigue
rechazado.

**Cisco**

~~~
show version
show running-config
show cdp neighbors detail
show lldp neighbors detail
show spanning-tree detail
show interfaces status
show ip route
show ip ospf neighbor
~~~

**Fortinet**

~~~
get system status
show full-configuration
get router info routing-table all
diagnose lldprx neighbor summary
show firewall policy
~~~

**Huawei**

~~~
display version
display current-configuration
display lldp neighbor brief
display stp brief
display interface brief
display eth-trunk
display ip routing-table
~~~

**Aruba**

~~~
show version
show running-config
show lldp neighbor-info detail
show spanning-tree detail
show interface brief
show vlan
show ip route
~~~

**MikroTik**

~~~
/system/resource/print
/export terse
/ip/neighbor/print detail
/interface/bridge/port/print
/ip/firewall/filter/print
/ip/route/print
~~~

Con transporte `restapi` (Fortinet, Aruba y MikroTik) el motor no abre sesion SSH:
hace GET a las rutas del API del equipo, que tambien son de solo lectura:

| Familia | Lecturas REST que pide el motor |
|---|---|
| Fortinet | /api/v2/cmdb/system/interface, /api/v2/cmdb/firewall/policy, /api/v2/monitor/system/status, /api/v2/monitor/router/ipv4, /api/v2/monitor/system/config/backup?scope=global |
| Aruba | /rest/v10.04/system/interfaces/%2A/lldp_neighbors?attributes=neighbor_info&depth=2, /rest/v10.04/system/vlans |
| MikroTik | /rest/system/resource, /rest/ip/neighbor, /rest/interface/bridge/port, /rest/ip/firewall/filter, /rest/ip/route |

### 12.5 Piloto: un solo equipo primero

No se pasa de golpe a toda la red. El piloto es el filtro que decide si la
plataforma entra en produccion.

1. **Un equipo de bajo riesgo**: un switch de acceso, no un firewall de borde ni un
   router de salida. Se declara en el inventario (`inventory.yaml`, fuera de Git)
   con un unico dispositivo y con el metodo de transporte de la tabla 12.1.
2. **Credenciales por variable de entorno**: `NETSEC_DEV_<ID>_USER` y
   `NETSEC_DEV_<ID>_PASS` en el `.env` del servidor (ignorado por Git). El
   inventario no guarda contrasenas.
3. **Una sola ejecucion**, a mano y con la plataforma bajo vigilancia:

~~~
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/scan -Headers @{ 'X-NetSec-Token' = $env:NETSEC_API_TOKEN } -ContentType 'application/json' -Body '{"mode":"inventory","force":true}'
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/health | ConvertTo-Json
~~~

4. **El escaneo devuelve datos**: `/api/health` informa `scan_status`, `counts`
   (nodos, enlaces, alertas) y `errors`; `/api/topology` devuelve el grafo. Un
   equipo legible aparece como nodo con sus interfaces y sus vecinos.
5. **El escaneo no modifica nada**. La comprobacion la hace el tecnico, porque el
   motor no tiene forma de assurelo solo:
   - Antes del escaneo: `show running-config` (o el equivalente de la familia) y
     guardar una copia para comparar.
   - Despues del escaneo: repetir la misma orden y **comparar**: la salida tiene
     que ser identica, byte a byte.
   - Revisar la bitacora (`data/events.jsonl`): solo eventos de sesion y de
     lectura, ninguno de escritura.
6. **Criterio de paso a produccion**. Se pasa a produccion cuando se cumplen
   **las tres** condiciones:
   - el piloto se repite en **un equipo por familia** (cinco equipos) y en **dos
     ciclos completos** de escaneo sin un solo error de conexion ni de timeout;
   - la comparacion de configuracion antes/despues da **cero diferencias** en los
     cinco equipos, revisada y firmada por el tecnico;
   - seguridad de la empresa (SOC) valida el usuario de solo lectura y el
     inventario, y aprueba la conexion del servidor a la red.

Mientras el piloto no termine, el servidor **no** se conecta al resto de la red:
el inventario contiene solo los equipos del piloto.

### 12.6 Ventana de cambio y precauciones

- **Ventana**: una sola, fuera de horario de peering y de cambios de la red, en
  horario de mantenimiento declarado a la red y al SOC. Idealmente fuera del
  periodo de facturacion de los clientes finales. Anotar inicio y fin en el
  parte de cambio.
- **Un cambio, un equipo**: preparar el usuario en un equipo, comprobarlo y pasar
  al siguiente. No preparar veinte cuentas a la vez: un error de sintaxis en la
  plantilla se multiplica.
- **Copia previa**: antes de tocar la configuracion de un equipo, guardar la
  configuracion vigente (`show running-config`, `show full-configuration`,
  `display current-configuration` o `/export terse`) en el repositorio de
  respaldos de la red. Es la que se usa en el rollback.
- **Sin cambios ajenos**: si alguien mas esta cambiando el equipo en la misma
  franja, se espera. La configuracion que se lee y la que se compara tienen que
  ser la misma.
- **Credenciales fuera del repositorio**: la contrasena vive solo en el `.env` del
  servidor, con permisos restrictedos para el usuario del servicio. Nunca en el
  inventario, nunca en un ticket.
- **Sesion unica**: el transporte SSH abre **una** sesion por equipo y la
  reutiliza. Si el equipo tiene un limite de sesiones, se tiene en cuenta antes
  de ampliar el piloto a toda la red.
- **Solo lectura, de verdad**: el motor no tiene remediacion ejecutable, ni una
  ruta de escritura, ni un verbo HTTP de escritura. Lo que se ve en la interfaz
  como recomendacion es texto para que lo aplique el operador.

### 12.7 Checklist de rollback

Si algo falla (permisos mal puestos, un equipo inestable, una alerta que no se
entiende), se revierte en este orden. **Ningun paso es automatico**: la plataforma
no escribe, asi que todo lo que se deshace lo deshace el tecnico a mano.

- [ ] **Dejar de escanear**: poner el servidor en pausa y quitar los equipos del
      inventario (`inventory.yaml`), para que no se dispare ni un escaneo mas.
- [ ] **Revocar el usuario en el equipo**. Cisco:
      `configure terminal` / `no username netsec_atlas` / `exit` / `write memory`.
      Fortinet: `config system admin` / `edit netsec_atlas` / `next` /
      `config system admin` / `delete netsec_atlas` / `end`.
      Huawei: `system-view` / `aaa` / `undo local-user netsec_atlas` / `quit` /
      `save`. Aruba: `no manager user netsec_atlas`.
      MikroTik: `/user remove [find name=netsec_atlas]`.
- [ ] **Rotar la credencial**: cambiar la contrasena en el equipo y borrar las
      variables `NETSEC_DEV_<ID>_USER` y `NETSEC_DEV_<ID>_PASS` del `.env`.
      Una credencial que salió del servidor se da por comprometida.
- [ ] **Borrar la cookie y el token de la plataforma**: cerrar las sesiones del
      navegador (la cookie `netsec_session` es HttpOnly y se invalida al reiniciar
      el servidor) y **rotar `NETSEC_API_TOKEN`**, de modo que los scripts que
      llaman a la API con `X-NetSec-Token` dejen de valer.
- [ ] **Restaurar el equipo** si llego a cambiarse algo: cargar la copia previa
      de la configuracion (seccion 12.6) y comprobar con la misma orden de lectura
      que el equipo vuelve a su estado. Si no hay copia previa, se escala al
      responsable del equipo: no se improvisa una restauracion.
- [ ] **Limpiar el estado local**: el snapshot con los datos del escaneo se puede
      borrar de la base local (`NETSEC_DB_PATH`) si contiene informacion que no
      debe quedar en el servidor. Los eventos de `data/events.jsonl` se archivan
      segun la politica de retencion.
- [ ] **Dejar constancia**: que paso, que equipo, que comando, que hora y quien
      revirtio. El parte de cambio se actualiza y el SOC recibe el aviso.
- [ ] **Volver a empezar** por el piloto (seccion 12.5), nunca desplegando a toda
      la red con el punto de partida fallido.

### 12.8 Comprobacion automatica

La coherencia entre esta guia y la politica del motor no es una promesa, es un
test:

~~~
.venv/Scripts/python -m pytest tests/test_production_guide.py -q
~~~

El test recorre el fichero de perfiles y, para cada familia, comprueba que cada
comando de `commands` pasa `check_cli`, que la lista coincide con la del driver,
que la familia existe en la allowlist del motor y que un comando de escritura
sigue rechazado.

---

## 13. Despliegue en un servidor: TLS, rutas portables y versionado

El servidor de la empresa se enlaza a una direccion que **no** es de bucle local:
todo el trafico sale de la maquina. Por eso el arranque comprueba el TLS.

### 13.1 TLS

TLS lo termina uvicorn, no la aplicacion. La app solo comprueba, al arrancar, que
los ficheros declarados existen y son legibles.

| Variable | Para que sirve |
|---|---|
| `NETSEC_REQUIRE_TLS` | Con `1` el arranque **aborta** si no hay TLS configurado. |
| `NETSEC_SSL_KEYFILE` | Ruta de la clave privada (la comprueba la app al arrancar). |
| `NETSEC_SSL_CERTFILE` | Ruta del certificado (la comprueba la app al arrancar). |

Arranque con TLS:

~~~
uvicorn backend.api.main:app --host 0.0.0.0 --port 8000 --ssl-keyfile netsec.key --ssl-certfile netsec.crt
~~~

Si el arranque se hace con `NETSEC_HOST` fuera de bucle local y sin TLS, el log
registra un **WARNING** con la orden exacta que hay que usar. Si la plataforma solo
se usa en local, deja `NETSEC_HOST=127.0.0.1` y no hace falta nada de esto.

Con TLS a medias (una sola de las dos variables) el arranque **aborta**: un TLS
incompleto es peor que no tener TLS.

### 13.2 Rutas portables

`NETSEC_DB_PATH` e `NETSEC_INVENTORY` se resuelven contra `PROJECT_ROOT` (la raiz
del repositorio), no contra el directorio desde el que se arranca el proceso.
Arrancar desde otro directorio usa la base y el inventario correctos.

---

## 14. Informes y tendencia

### 14.1 Informe HTML por equipo

El informe se genera desde un snapshot guardado (no hace falta red ni hardware) y
sale en un **HTML autocontenido**: ni un CDN, ni una dependencia externa, ni
scripts. Se abre en el navegador y se imprime a PDF desde el propio navegador.

~~~
.venv/Scripts/python scripts/export_report.py --last --out artifacts/informe.html
.venv/Scripts/python scripts/export_report.py --snapshot 42 --cliente "ACME" --out artifacts/informe-acme.html
~~~

El informe lleva: portada (cliente, fecha, modo y snapshot), resumen por severidad
y por categoria, **una seccion por equipo** ordenada de mayor a menor severidad con
la evidencia y la remediacion, el apartado de CVE y las notas de alcance.

Un `--snapshot` inexistente no es un fallo silencioso: el script responde con
exit 2 y lista los snapshots disponibles.

### 14.2 Tendencia (drift) entre snapshots

La tendencia compara dos snapshots y dice **que ha cambiado**: equipos que
aparecieron o desaparecieron, interfaces y enlaces que cambiaron, hallazgos nuevos
y resueltos. Es la misma base que `GET /api/drift`, pero con el detalle.

~~~
Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/report/trend?from_id=41&to_id=42" | ConvertTo-Json
~~~

En la interfaz, el boton **Tendencia** de la barra superior abre la vista de
comparacion, con los chips "Desde" y "Hasta" para elegir los dos snapshots.

---

## 15. Calidad continua: CI, linters y pre-commit

### 15.1 Lo que corre en cada push

GitHub Actions (`.github/workflows/ci.yml`) tiene tres trabajos:

| Trabajo | Que comprueba |
|---|---|
| `python` | `ruff check`, `mypy` y `pytest` con cobertura (`pytest-cov`) |
| `frontend` | `node --check` de los modulos ES y `tests/test_frontend.py` |
| `contrato` | matriz golden, los 12 criterios de la Fase 11 y la semilla de CVE en modo offline |

Dependabot (`.github/dependabot.yml`) vigila las dependencias de pip y las
acciones de GitHub.

### 15.2 En local

~~~
.venv/Scripts/python -m ruff check backend scripts tests
.venv/Scripts/python -m mypy
.venv/Scripts/python -m pytest -q --cov=backend --cov-report=term-missing
~~~

Las herramientas de desarrollo van pineadas en `requirements-dev.txt` y se
instalan dentro del venv del proyecto:

~~~
.venv/Scripts/python -m pip install -r requirements-dev.txt
~~~

`pre-commit` (`.pre-commit-config.yaml`) ejecuta los mismos chequeos antes de
cada commit:

~~~
.venv/Scripts/python -m pip install pre-commit
.venv/Scripts/python -m pre_commit install
~~~


---

## 16. Servicios e infraestructura por equipo

Cada equipo del inventario puede declarar **los servicios que levanta** y **la
infraestructura que lo sostiene**. Son datos **declarativos**: los declara el
operador en el inventario y la plataforma los valida, los sanea y los expone en
la API, en la ficha del equipo y en el informe. **No se sondea nada**: la
plataforma no abre puertos ni lista procesos, sigue siendo de solo lectura.

### 16.1 Que se declara

~~~
- id: SRV-APP-LNX01
  vendor: linux
  role: server
  services:
    - name: API de negocio
      port: 8443
      protocol: https
      exposure: dmz          # wan | dmz | lan | internal | unknown
      description: API de pedidos del cliente
      critical: true
      owner: Equipo de aplicaciones
  infrastructure:
    platform: vmware           # vmware | kvm | nutanix | cloud | appliance | baremetal
    platform_detail: vSphere 8.0 - cluster app-cluster
    os: ubuntu
    os_detail: 24.04 LTS
    hosting: Datacenter Santiago
    location: Rack A2 - U18
    provider: Cliente
~~~

Cada servicio declara nombre, puerto, protocolo, exposicion, descripcion,
criticidad y propietario. La infraestructura declara la tecnologia que lo
hospeda, el sistema operativo, el hosting, la ubicacion fisica y el proveedor.
Los dos bloques son opcionales: un equipo sin ellos sale con la ficha vacia.

### 16.2 Que se valida

Un inventario con un servicio mal declarado se rechaza entero, con un mensaje
que nombra el equipo y el servicio:

| Situacion | Resultado |
|---|---|
| Servicio sin `name` | error: no se admiten servicios anonimos |
| Servicio repetido en el mismo equipo | error |
| Puerto fuera de 1-65535 o no numerico | error |
| Exposicion que no es `wan`, `dmz`, `lan`, `internal` o `unknown` | error |
| Texto con un secreto (`password=...`) | el valor queda enmascarado |

### 16.3 Donde se ve

- **En la interfaz**: pestana "Servicios e Infraestructura" en la ficha del
  equipo, con la infraestructura arriba y la tabla de servicios debajo. El
  panel de inventario indica cuantos servicios declara cada equipo.
- **En la API**: `GET /api/devices/{device_id}` devuelve `device.services` y
  `device.infrastructure`; `GET /api/devices` devuelve `services_count`.
- **En el informe**: seccion "Servicios e infraestructura" dentro de la
  seccion de cada equipo, con lo que declara el inventario.
- **Tras un reinicio**: si el servidor arranca restaurando el ultimo snapshot, la
  ficha se arma con lo que quedo guardado, con los servicios y la infraestructura
  incluidos.

Los datos se guardan en el snapshot (columnas `services` e `infrastructure` de
la tabla `devices`, esquema v2), asi que un informe antiguo se puede volver a
generar con los servicios que tenia el snapshot.
