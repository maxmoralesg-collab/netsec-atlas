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
| GET | /api/devices/{id} | Ficha completa con config sanitizada, evidencias y remediacion |
| POST | /api/scan | Lanza el escaneo (mode mock_lab o inventory) |
| GET | /api/alerts | Filtros severity, category, device_id, link_id (excluyentes) |
| GET | /api/snapshots | Historial de escaneos |
| GET | /api/drift | Diferencias entre dos snapshots |
| GET | /api/events | Bitacora de eventos (kind, limit) y contadores por familia |
| POST | /api/copilot/analyze | Analisis contextualizado |

Documentacion interactiva: http://127.0.0.1:8000/api/docs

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
                     benchmark.py, measure_transport_coverage.py
tests/               suite pytest (497 casos, incluida la validacion del frontend)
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
con retardo y el re-escaneo del laboratorio responden.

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
| #inspector | data-inspector-open | true con ?select=ACC-CISCO-02 |
| #config-viewer | data-rendered | true con ?select=ACC-CISCO-02&tab=config |

Ultima ejecucion (Chrome 159.0.8154.58): 9 nodos, 10 enlaces, 32 alertas, 0 errores,
17 iconos en cache, sin excepciones de JavaScript y sin avisos de CSP.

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

