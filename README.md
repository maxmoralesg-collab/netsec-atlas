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

El modo laboratorio simula una red corporativa chilena de 7 equipos reales de las 5 marcas
con 18 fallas inyectadas de forma determinista. No requiere hardware ni red externa.

~~~
cd NetSec-Atlas
py -3.13 -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt -r requirements-dev.txt
.venv/Scripts/python -m pytest -q
.venv/Scripts/python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
~~~

Luego abre http://127.0.0.1:8000/ en el navegador. El mapa se dibuja solo: al arrancar, la
API ejecuta un escaneo del laboratorio si no existe un snapshot previo.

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

   .env.example ya trae los nombres de variablereserved para cada equipo:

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

4. Lanza el escaneo real:

~~~
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/scan -Method Post -ContentType 'application/json' -Body '{"mode":"inventory","force":true}'
~~~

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
| POST | /api/copilot/analyze | Analisis contextualizado |

Documentacion interactiva: http://127.0.0.1:8000/api/docs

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
  frame-ancestors none y validacion del header Origin en los POST.
- **XSS**: el frontend inserta todo dato dinamico con textContent o con el helper
  escapeHtml de frontend/js/api.js.

---

## 7. Estructura del proyecto

~~~
backend/core/        safety.py (allowlist), config.py, logging.py, versioning.py
backend/models/      schemas.py (modelo normalizado)
backend/drivers/     5 drivers + stub PAN-OS + transportes (rest, netconf, ssh)
backend/mock_lab/    topologia de 7 equipos y fixtures en sintaxis real
backend/engine/      scanner, topology_builder, auditor, 5 analizadores, cve_checker
backend/db/          storage.py y schema.sql (SQLite con WAL)
backend/api/         FastAPI: rutas, middleware de seguridad, manejo de errores
backend/copilot/     modo determinista y modo LLM BYOK
frontend/            index.html, css, js (ES Modules), vendor/cytoscape.min.js
scripts/             seed_cve_db.py, verify_cve_seed.py
tests/               suite pytest (215+ casos)
data/                cve_seed.json (verificada contra NVD) y advisories.json
~~~

---

## 8. Verificacion visual

~~~
.venv/Scripts/python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
chrome --headless=new --disable-gpu --no-sandbox --virtual-time-budget=8000 --dump-dom http://127.0.0.1:8000/
chrome --headless=new --disable-gpu --no-sandbox --window-size=1600,1000 --virtual-time-budget=8000 --screenshot=artifacts/topology.png http://127.0.0.1:8000/
~~~

El panel de diagnostico expone data-nodes, data-links, data-alerts y data-errors para
aserciones automaticas. Con el parametro ?select=ACC-CISCO-02 el inspector abre de forma
determinista sobre ese equipo.

---

## 9. Alcance

- El modo real esta implementado (API nativa, NETCONF y SSH) pero **no fue validado contra
  hardware fisico**: la entrega certify el modo mock_lab al 100%.
- Palo Alto PAN-OS queda como punto de extension (driver registrado, sin transporte).
- SNMPv3 no se implementa.
- La remediacion es orientativa: el operador la valida antes de aplicarla.
