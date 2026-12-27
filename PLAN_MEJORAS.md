# PLAN DE MEJORAS — NetSec Atlas

Endurecimiento para uso con clientes reales, sobre la base del trabajo de la Fase 7.

Fecha: 2026-12-23 | Alcance: `D:\Proyectos\BOT_NETWORK\NetSec-Atlas` | Fases: 8 a 12

---

## 1. Resumen ejecutivo

NetSec Atlas audita redes en modo **estrictamente solo lectura** y ya tiene un motor solido:
5 drivers con sus transportes, motor de topologia, 5 analizadores, verificador de CVEs, API con
cabeceras de seguridad, copiloto y mapa Cytoscape. La arquitectura respeta la regla de oro y el
harness de solo lectura es real (verificado: todo comando saliente pasa por `check_cli`).

La investigacion (4 auditorias por ambito + 8 comprobaciones ejecutadas sobre el codigo real)
encontro **32 defectos**, concentrados en cuatro capas:

| Capa | Estado | Impacto |
|---|---|---|
| Entrega | **rota** | El frontend sin commitear no arranca: `copilot.js` busca `#copilot` y `#copilot-close`, que ya no existen en el HTML. El error aborta `main.js` a nivel de modulo y no se dibuja ni el mapa. Suite en 247/248 con 1 rojo. |
| Superficie de ataque | **abierta** | Sin autenticacion, `Origin` evadible con DNS rebinding, `POST /api/scan` acepta una ruta de inventario arbitraria (fuga de credenciales a hosts del atacante) y el sanitizador deja hashes y cifrados en claro. |
| Precision | **deficiente** | Reglas que no disparan donde corresponde (`rapid-pvst`, VRP, any-any de Fortinet, CVE de IOS) y reglas que disparan sin evidencia ("sin puerto bloqueado", "Root Bridge"). La vecindad LLDP se pierde: 0 de 2 vecinos parseados. |
| Escala | **bloqueante** | Escaneo secuencial con **una sesion SSH por comando**: 200 equipos Cisco = 1 600 handshakes, ~13 h en serie. BD sin migraciones, sin indices y sin poda. |

Objetivo de este plan: **dejar la plataforma lista para operarse en redes de clientes**, con la
entrega cerrada, la superficie de ataque sellada, la deteccion fiable y el escaneo con escala.

Principio innegociable: se mantiene la politica de **solo lectura**. Ninguna tarea de este plan
introduce la capacidad de escribir en un dispositivo.

---

## 2. Metodologia y baseline medido

Cuatro auditorias paralelas, con ambitos disjuntos, mas comprobaciones propias sobre el codigo
ejecutado. Todo hallazgo de esta lista fue **reproducido**, no deducido.

| Metrica | Valor medido | Donde |
|---|---|---|
| Suite pytest | 247 pasan, 1 falla (`test_frontend.py::test_todos_los_modulos_js_son_alcanzables_desde_main`) | `.venv\Scripts\python -m pytest -q` |
| Escaneo del lab | 9 nodos, 10 enlaces, 32 hallazgos, 7 criticos, 14 CVE, 0 errores | `POST /api/scan` |
| Documentado | 7 equipos, 18 fallas, "231 casos" | README, PLAN_DESARROLLO |
| Comandos por equipo | Cisco 8, Huawei 7, Aruba 7, MikroTik 6, Fortinet 5 | `cli_commands` de cada driver |
| Sesiones SSH | 1 por comando (no por equipo) | `drivers/base.py:116` + `transports/ssh.py:35` |
| Escala estimada | 200 equipos Cisco = 1 600 handshakes, ~13 h en serie | calculo con `conn_timeout=30 s` |
| Cobertura de transportes | 0 tests para `SafeHttpClient`, `SafeNetconfSession`, `SafeSshSession` | grep en `tests/` |
| `SafeHttpClient` / `SafeNetconfSession` | **sin ningun llamador** en `backend/` | grep |
| Analizadores | 5 (incompatibility, loop, cli_hardening, firewall_policy, cve_update) | `engine/analyzers/` |
| Hallazgos con ID posicional | `F-02`, `F-02.2` (reordenan con cada enlace nuevo) | `engine/auditor.py` |
| Tooling | sin CI, ruff, mypy, pytest-cov, pre-commit ni Dependabot | `.github/` inexistente |
| Worktree | 5 modificados + 3 nuevos sin commitear | `git status --short` |

Comprobaciones ejecutadas que sustentan los hallazgos de mayor severidad:

```
check_cli("linux", "uname -a")                       -> SafetyError (familia inexistente)
sanitize_secrets("enable secret level 15 5 $1$xyz$ABCDEF")
                                                  -> "enable secret ***REDACTED*** 15 5 $1$xyz$ABCDEF"
sanitize_secrets("key 7 0123456789")                -> sin cambios
sanitize_secrets("radius server key 7 0822455D0A16") -> sin cambios
compare_versions("12.4.15", "12.4.15a")              -> 0   (sufijo de train colisiona)
compare_versions("V800R018C00", "V200R021C00SP1", "vrp") -> 1  (orden VRP invertido)
version_in_ranges("16.12.10", [{fixed_exclusive: "16.12.10a"}]) -> False (falso negativo)
parse_lldp_neighbors(cdp_2_vecinos)                 -> []  (0 vecinos de 2)
parse_lldp_neighbors("Interface: eth0")             -> ValueError: not enough values to unpack
```

---

## 3. Hallazgos consolidados

Severidad: **A** alta, **M** media, **B** baja. La columna *Fase* indica donde se resuelve.

| ID | Sev | Ambito | Ubicacion | Hallazgo | Fase |
|---|---|---|---|---|---|
| E-01 | A | Frontend | `frontend/js/copilot.js:6,22` | Busca `#copilot` y `#copilot-close`, ausentes en `index.html`; `new CopilotDrawer()` en `main.js:37` lanza y aborta el modulo: no carga mapa, alertas ni diagnostico. | 8 |
| E-02 | A | Frontend | `frontend/index.html:48-71` | Las 4 secciones nacen `hidden` y solo `panels.js` las muestra, pero `panels.js` no se importa: buscador, filtros, lista de alertas y lista de dispositivos quedan inalcanzables. | 8 |
| E-03 | A | Frontend | `frontend/js/inspector.js:32` | `this.body.textContent = ""` borra la cabecera estatica (`#inspector-close`, `#inspector-expand`, `#inspector-icon`, `#inspector-tabs`): no hay forma de cerrar el panel. | 8 |
| E-04 | M | Frontend | `frontend/js/main.js:2-6` | `inventory.js` y `panels.js` son codigo huerfano (7 KB) y su unico test (`test_frontend.py:97`) es el rojo actual. | 8 |
| E-05 | M | Frontend | `frontend/js/main.js:52`, `js/map.js:253-275` | Sin debounce en el buscador: `applyFilter` recorre todos los elementos y hace 2 `getElementById` por arista en cada pulsacion (O(N+E) por tecla). | 8 |
| E-06 | M | Frontend | `frontend/js/inspector.js:46`, `alerts.js:109` | Regresion de accesibilidad: sin `role="tab"`/`aria-selected`, tarjetas de alerta no operables por teclado y se perdio el `aria-live` del copiloto. | 8 |
| S-01 | A | API | `backend/api/main.py:65-83` | Validacion de `Origin` evadible con DNS rebinding: compara el `netloc` de `Origin` con el `Host` que elige el cliente. | 9 |
| S-02 | A | API | todo el router | Sin autenticacion: cualquier proceso local puede POST `/api/scan` y `/api/copilot/analyze` y consumir la clave LLM del `.env`. | 9 |
| S-03 | A | API | `backend/api/routes_scan.py:21,54` | `payload.inventory` va crudo a `load_inventory()`: lee cualquier YAML del disco y conecta por SSH a los hosts declarados **con las credenciales del operador**. | 9 |
| S-04 | A | Nucleo | `backend/core/safety.py:170-194` | El sanitizador enmascara solo el token siguiente a la clave: `enable secret level 15 5 <hash>` y `community read cipher <valor>` dejan el secreto visible; `key`, `token` y `api-key` sueltos no se enmascaran. | 9 |
| S-05 | A | Nucleo | `backend/core/safety.py:41-51` | La familia `linux` no existe en `ALLOWED_PREFIXES`: el driver de la Fase 7 es inservible en modo real, y anadir `ip` a ciegas abriria `ip route add`. | 9 |
| S-06 | M | Nucleo | `backend/core/safety.py:155-168`, `transports/rest.py:46` | `SAFE_QUERY_VALUES` exime a todas las claves bloqueadas (`?file=get`, `?password=list` pasan) y `check_http` no valida el host: `urljoin` puede escapar del `base_url` (SSRF latente). | 9 |
| S-07 | M | Nucleo | `backend/drivers/transports/netconf.py:40,53` | `hostkey_verify=False` (MITM) y el filtro se pasa como `source` de `get_config`. | 9 |
| S-08 | M | Nucleo | `backend/core/config.py:73-83`, `core/logging.py:13-40` | `repr(Settings)` imprime `llm_api_key`; el filtro de logs no cubre `exc_info` ni los loggers de uvicorn. | 9 |
| S-09 | M | Nucleo | `backend/api/routes_scan.py:57` | El error 400 devuelve la ruta del sistema: oraculo de existencia de ficheros. | 9 |
| M-01 | A | Motor | `backend/engine/scanner.py:115-117` | Una excepcion en un analizador aborta `scan()` **antes** de `save_snapshot`: se pierde el escaneo completo. | 10 |
| M-02 | A | Motor | `backend/core/versioning.py:11-17` | `compare_versions("12.4.15","12.4.15a") == 0`: el sufijo de train colisiona y `version_in_ranges` da `False` para un equipo vulnerable (falso negativo de CVE). | 10 |
| M-03 | A | Motor | `backend/core/versioning.py:42-53` | Orden VRP invertido: `V800R018C00` > `V200R021C00SP1`; la alerta `UPDATE-VRP` nunca se emite. | 10 |
| M-04 | A | Motor | `backend/drivers/lldp.py:44-60` | Se pierde la vecindad: un bloque CDP de 2 vecinos devuelve **0**; la forma `lldpcli` (`Interface:`) lanza `ValueError` y tumba el equipo (`status=error`). Se pierden enlaces L2 y con ellos hallazgos. | 10 |
| M-05 | A | Motor | `engine/analyzers/loops.py:18-40,119-131` | `rapid-pvst` no se normaliza (la regla CRITICAL PVST+/MSTP no dispara en Cisco moderno); el hallazgo de ciclo afirma "sin puerto bloqueado" sin campo de estado; "Root Bridge en acceso" solo comprueba que exista una prioridad declarada. | 10 |
| M-06 | A | Motor | `engine/analyzers/firewall_policy.py:33`, `drivers/fortinet.py:163` | El driver rellena `src`/`dst` con interfaces, nunca con direcciones: una politica any-any real no genera ninguna deteccion. | 10 |
| M-07 | M | Motor | `engine/analyzers/cli_hardening.py:18,52` | `WEAK_COMMUNITIES` definido y nunca usado (un community fuerte se reporta como debil); severidad CRITICAL incluso fuera de WAN; el `break` limita a 1 hallazgo por equipo; las regex de MikroTik asumen un orden de claves que RouterOS no emite. | 10 |
| M-08 | M | Motor | `engine/analyzers/incompatibility.py:29,74,161` | VLAN nativa no comparada si falta un lado (VRP omite `pvid`); MTU exige valor explicito en ambos extremos; la comparacion de subredes ignora la capa (trunk L2 con SVI distintas) y marca /31 y /32 como incompatibles; el descubrimiento asimetrico solo existe para Huawei. | 10 |
| M-09 | M | Motor | `engine/auditor.py` | IDs de hallazgo posicionales (`F-02`, `F-02.2`): reordenan al anadir enlaces y el drift reporta hallazgos nuevos y resueltos espurios. | 10 |
| M-10 | B | Motor | `models/schemas.py:135`, `topology_builder.py:163` | `Link.up` nunca se asigna e `Interface.is_up` no se propaga: los puertos `shutdown` aparecen activos. | 10 |
| M-11 | M | Drivers | `drivers/base.py:118-150` | La salida del equipo no se valida: `% Permission denied` se parsea como version y el equipo queda `ok` con 0 interfaces. | 10 |
| M-12 | B | Drivers | `mock_lab/loader.py:39-49` | Fixture ausente devuelve `""` en silencio: el equipo aparece con 0 interfaces y el escaneo sigue `"ok"`. | 10 |
| E-01b | A | Escala | `backend/engine/scanner.py:139`, `drivers/base.py:116` | Escaneo secuencial y una sesion SSH por comando: 1 600 handshakes y ~13 h para 200 equipos Cisco. | 11 |
| E-02b | M | Drivers | `backend/drivers/base.py:101-116` | `spec.method` se ignora: siempre SSH. `SafeHttpClient` y `SafeNetconfSession` no tienen llamadores, aunque README y el inventario los dan por activos (Fortinet `method: restapi` en el puerto 443 acabaria por SSH). | 11 |
| E-03b | M | Drivers | `backend/engine/scanner.py:56-86` | `load_inventory` descarta `netmiko_device_type` y `verify_ssl` del YAML: netmiko autodetecta. | 11 |
| E-04b | M | Persistencia | `backend/db/storage.py`, `schema.sql` | Sin migraciones (`user_version`), sin indices en `neighbors`/`firewall_policies`/`cve_alerts` (cada `WHERE snapshot_id` es escaneo completo), un unico lock serializa lecturas y escrituras, y sin poda (~1,6 MB por snapshot con 200 equipos). | 11 |
| E-05b | M | CVE | `engine/cve_checker.py:166-192`, `data/cve_seed.json` | `refresh_from_nvd` no cachea nada y devuelve `len(entries)` como total cacheado; `cache_cves` nunca se lee; la cobertura por `os_name` deja fuera `ios` y `linux`; la semilla tiene 9 de 11 CVE objetivo, **0 de Huawei**, y `verify_cve_seed.py` construye un CPE distinto al del generador y nunca compara los rangos. | 11 |
| C-01 | M | Ops | `backend/core/config.py:73-83` | `db_path` e `inventory_path` son relativos al CWD: arrancar desde otro directorio usa otra base y no encuentra el inventario. | 12 |
| C-02 | M | Ops | — | Sin TLS obligatorio ni aviso al exponer en `0.0.0.0`; sin guia de piloto ni checklist de rollback. | 12 |
| C-03 | M | Ops | — | Sin CI ni calidad estatica: nada detecta un worktree rojo (hoy hay uno) ni una dependencia deprecada (`StarletteDeprecationWarning`). | 12 |
| C-04 | M | Docs | `README.md`, `PLAN_DESARROLLO.md`, `ARQUITECTURA.md` | Deriva: "231 casos" (son 248), "7 equipos" (son 9), "18 fallas", fases hasta la 6 (hay una 7), vendor `linux` y roles `server`/`host`/`cloud` sin documentar. | 8 |
| C-05 | M | Docs | `README.md` §5, §7 | El contrato de API documentado no coincide con el codigo (`/api/devices/{id}` no expone `config` sanitizada como se describe; no hay paginacion pese a announcearse `page`/`limit`). | 12 |

---

## 4. Plan de fases

Cada fase cierra con **suite en verde**, `python -m compileall backend scripts tests` sin errores,
un commit coherente (`feat(fase-N)`) y la verificacion visual del frontend con Chrome por CDP
(procedimiento vigente documentado en README §8: `--headless --remote-debugging-port=9222`).

### Fase 8 — Cerrar la entrega (bloqueante)

> **Estado: ejecutada el 2026-12-23.** T8.1 a T8.6 completadas: el frontend arranca
> (verificado en Chrome headless), la suite queda en 257 casos en verde y la documentacion
> refleja el estado real. Queda abierto para la Fase 9: el token de API y el
> allowlist de origenes.

Objetivo: que la aplicacion cargue, la suite pase y la documentacion deje de mentir.

| Tarea | Hallazgo | Contenido | Criterio de salida |
|---|---|---|---|
| T8.1 | E-01 | Cablear el rediseño: alinear los ids del copiloto (`copilot-panel`, `copilot-close`) o hacer `copilot.js` tolerante a null; importar `PanelLayout` e `InventoryPanel` en `main.js`; arrancar la seccion por defecto y enlazar el rail. | `main.js` importa los 3 modulos; `test_frontend.py` pasa; el panel izquierdo muestra buscador, filtros y alertas. |
| T8.2 | E-03 | Decidir la cabecera del inspector: que `inspector.js` use la cabecera estatica del HTML (`#inspector-icon`, `#inspector-title`, `#inspector-close`, `#inspector-expand`, `#inspector-tabs`) en vez de borrar el cuerpo. | Se puede cerrar y expandir el panel; los tabs usan `role="tab"`/`aria-selected`. |
| T8.3 | E-04 | Convertir el test de alcanzabilidad en un contrato: modulos alcanzables, ids existentes en HTML, y los nuevos atributos `data-icons`/`data-left-state`/`data-right-state`/`data-map-state`. | `pytest -q` en verde (248/248). |
| T8.4 | E-05, E-06 | Debounce de 250 ms en el buscador, cache del indice de elementos y por id en `map.js`; restituir `aria-live` en el copiloto y hacer las tarjetas de alerta operables por teclado. | Un filtrado por segundo no recalcula el grafo; sin errores de consola en CDP. |
| T8.5 | E-04 | Verificacion visual por CDP: `data-nodes=9`, `data-links=10`, `data-alerts=30`, `data-errors=0`, `data-ready=true`, `data-inspector-open=true` con `?select=ACC-CISCO-02`, `data-rendered=true` tras abrir Configuracion CLI. | Capturas en `artifacts/`; los atributos coinciden con el estado real del lab. |
| T8.6 | C-04 | Reconciliar `README.md`, `PLAN_DESARROLLO.md` y `ARQUITECTURA.md`: conteos reales, vendor `linux`, roles `server`/`host`/`cloud`, contrato de API real y bitacora de la Fase 7. | `tests/test_docs.py` pasa comprobando **conteos reales**, no la cadena "Fase 6". |

Dependencias: ninguna. Bloquea a todas las demas fases (el frontend es la puerta de entrada).
Commit: `feat(fase-8): cierra el frontend, alinea la documentacion y deja la suite en verde`.

### Fase 9 — Sellar la superficie de ataque

> **Estado: ejecutada el 2026-12-26.** T9.1 a T9.10 completadas y 3 tareas extra
> (coste del copiloto, prompt injection y `.env.example`). Cambios sobre lo previsto:
> el navegador se autentica con una **cookie de sesion** HttpOnly y SameSite=Strict
> (el token de API no se publica en la pagina); el sanitizador enmascara todo el
> valor que sigue a la clave, no solo el primer token; y el inventario se confina
> ademas a las subredes autorizadas.

Objetivo: que solo el operador autenticado y desde el navegador local pueda operar la plataforma, y
que ningun secreto salga en claro.

| Tarea | Hallazgo | Contenido | Criterio de salida |
|---|---|---|---|
| T9.1 | S-02 | Token de API: `NETSEC_API_TOKEN` en `.env` (nunca versionado), cabecera `X-NetSec-Token`, comparacion con `hmac.compare_digest`, exigido en POST y en las rutas sensibles. | Sin token, `POST /api/scan` y `/api/copilot/analyze` devuelven 401. Test de regresion. |
| T9.2 | S-01 | Allowlist **fija** de origenes (`http://127.0.0.1:<puerto>`, `http://localhost:<puerto>`) independiente del `Host`; `TrustedHostMiddleware`; exigir `Sec-Fetch-Site: same-origin` cuando este presente. | `Origin: http://attacker.com` con `Host` propio → 403; el origen local → 200. |
| T9.3 | S-03 | `POST /api/scan` ignora `inventory` del cuerpo; usa `settings.inventory_path` resuelto contra `PROJECT_ROOT`; valida que el inventario este dentro del directorio permitido y que los hosts declarados esten en las subredes autorizadas; mensaje de error sin rutas. | Un `inventory` arbitrario en el cuerpo no cambia el archivo usado; un host fuera de rango se rechaza con 400. |
| T9.4 | S-04 | Sanitizador: enmascarar **el resto de la linea** tras claves sensibles y anadir variantes (`key`, `token`, `api-key`, `privkey`, `*-key`). Aplicarlo tambien a interfaces y politicas, no solo a `raw_config`. | Test con los 4 casos verificados (`enable secret level 15 5 ...`, `community read cipher ...`, `key 7 ...`, `radius server key 7 ...`): sin valor visible en BD, API ni prompt. |
| T9.5 | S-05 | Allowlist de la familia `linux`: raices de solo lectura (`uname`, `ip addr`, `ip link`, `lldpcli show`, `ss`) con denylist explicita de escritura (`ip route add`, `ip addr add`, `ip link set`, `lldpcli set`, `ip fw`, `ip dhcp-server`). | `check_cli("linux","uname -a")` pasa; `ip route add ...` se bloquea; el driver Linux funciona en modo real. |
| T9.6 | S-06 | `check_http`: exencion de valores seguros solo para `action`/`cmd`; rechazar siempre `file`/`key`/`password`/`set`/`command`; validar que el host del URL resultante sea el del `base_url`. | `?file=get` y `?password=list` se bloquean; un `urljoin` con host ajeno se rechaza. |
| T9.7 | S-07 | NETCONF: `hostkey_verify=True` con `known_hosts`; el filtro va como argumento propio y no como `source`. | Test con el transporte simulado; la conexion sin host conocido falla con error claro. |
| T9.8 | S-08 | `Settings` con `field(repr=False)` para las claves; filtro de sanitizado aplicado a `exc_info` y a los loggers de uvicorn. | `repr(get_settings())` no contiene `llm_api_key`; el log de excepcion no filtra secretos. |
| T9.9 | S-09 | Errores sin rutas del sistema: mensaje fijo y sin eco del path. | `400` sin ruta ni nombre de archivo. |
| T9.10 | — | Test de regresion de la **politica de solo lectura** (AGENTS.md §2): cada comando de escritura por familia, cada metodo HTTP no GET/HEAD, cada parametro de mutacion y el caso de smuggling siguen bloqueados. | Suite de safety ampliada y en verde; el bloqueo se puede demostrar con una linea. |

Dependencias: T9.1 y T9.2 antes que T9.3 (el inventario arbitrario solo es peligroso sin auth).
Commit: `feat(fase-9): autenticacion por token, origenes permitidos y sanitizado sin fugas`.

### Fase 10 — Corregir el motor de deteccion

Objetivo: que cada alerta sea verdad y que ninguna falta. Antes de tocar una regla se congela una
**matriz de casos positivos y negativos** (golden file) para que la correccion no se lose de vista.

> **Estado: ejecutada (2026-12-26).** Se congelo la matriz golden del laboratorio
> (`tests/golden/mock_lab_matrix.json`, 32 detecciones) y se corrigieron las catorce tareas:
> aislamiento de analizadores, versionado semantico y VRP, parser de LLDP/CDP, estado de
> puerto STP, modelo de politica con direcciones, veredicto de community SNMP, MTU y
> subredes efectivas, identificadores por hash de contenido, estado del enlace, validacion
> de version y de fixture, y semilla de CVE con 12 entradas verificadas contra NVD.
> El laboratorio paso de 30 a 32 hallazgos (7 criticos, 14 avisos de CVE) y la suite
> quedo en 428 casos en verde.
>
> **Desviacion documentada (T10.13):** NVD indexa el firmware de Huawei por producto
> (`ne40e_firmware`, `cx600_firmware`) y con version exacta, sin rangos; no hay ningun
> CVE de Huawei en NVD que cubra el train V800R018 (la version del equipo del laboratorio,
> VRP 8.180). Por eso el equipo Huawei del laboratorio recibe el aviso de firmware
> pendiente (`UPDATE-VRP`) y no una alerta de CVE: el motor no inventa una vulnerabilidad
> que la fuente de verdad no respalda. La entrada de Huawei en la semilla
> (CVE-2016-6178) esta verificada contra NVD y dispara para un equipo VRP en un train
> afectado.

| Tarea | Hallazgo | Contenido | Criterio de salida |
|---|---|---|---|
| T10.0 | — | Congelar la matriz: 18 fallas inyectadas + casos negativos explicitos (VLAN coherente, MTU igual, community fuerte, politica restringida, IOS parcheado) en `tests/test_auditor.py` y `tests/test_cve_checker.py`. | La matriz es la referencia: todo cambio de regla debe mantenerla en verde. |
| T10.1 | M-01 | Aislar cada analizador: `Auditor.audit` captura la excepcion por analizador, lo marca como fallido y continua; el snapshot se persiste igual. | Con un analizador que lanza, `scan()` devuelve `status="partial"` y `save_snapshot` se ejecuta. |
| T10.2 | M-02 | `versioning`: el sufijo de train (`a`, `b`) como componente de orden inferior; comparacion semantica por token numerico. | `compare_versions("12.4.15","12.4.15a") == -1` y `version_in_ranges("16.12.10", [{fixed_exclusive:"16.12.10a"}]) == True`. |
| T10.3 | M-03 | Orden VRP: `V800` < `V200`; la comparacion no puede tratar el numero V como ordinal. | `compare_versions("V800R018C00","V200R021C00SP1","vrp") < 0` y la alerta `UPDATE-VRP` se emite para VRP 8.x. |
| T10.4 | M-04 | `lldp.py`: `flush()` al detectar un nuevo `Device ID:`; deducir el protocolo del bloque (`Port ID (outgoing port):` ⇒ CDP); parseo tolerante de `Port ID`/`Interface` sin `ValueError`. | El bloque CDP de 2 vecinos devuelve 2 vecinos; la forma `lldpcli` no tumba el equipo; el grafo recupera los enlaces L2 del lab. |
| T10.5 | M-05 | `loops.py`: normalizar cualquier modo que contenga `pvst`; anadir `stp_port_state` al modelo y no afirmar "sin puerto bloqueado" sin evidencia; "Root Bridge" solo si la prioridad gana frente al core, con la prioridad por VLAN real. | `rapid-pvst` vs `mstp` genera CRITICAL; el hallazgo de ciclo cita la linea que lo demuestra. |
| T10.6 | M-06 | Modelo `FirewallPolicy` con `srcaddr`/`dstaddr`/`srcintf`/`dstintf`; el driver Fortinet los rellena; la regla any-any exige direcciones, no interfaces. | Una politica `srcaddr=all,dstaddr=all` sin UTM/IPS genera CRITICAL; una politica restringida no genera nada. |
| T10.7 | M-07 | `cli_hardening.py`: usar `WEAK_COMMUNITIES`; separar la severidad WAN de la de exposicion general; quitar el `break`; regex de MikroTik tolerante al orden de claves de RouterOS. **Ojo**: desde la Fase 9 el valor de la community llega enmascarado al analizador, asi que el juicio "community debil vs fuerte" hay que tomarlo del valor previo al saneado (capturarlo en el driver, antes de sanear). | Un community fuerte no se reporta; se reportan las multiples politicas WAN de un equipo. |
| T10.8 | M-08 | `incompatibility.py`: materializar el PVID por defecto (1) al parsear VRP; MTU efectivo 1500 cuando no se declara; comparar subredes solo en enlaces L3 y tratar /31 y /32 como compatibles; asimetria de descubrimiento generica (no solo Huawei). | La matriz de la T10.0 sigue verde y los casos negativos nuevos tambien. |
| T10.9 | M-09 | ID de hallazgo por hash de contenido (`INC-xxxx`) en lugar de posicional. | El drift entre dos snapshots con el mismo grafo no reporta hallazgos nuevos ni resueltos. |
| T10.10 | M-10 | Propagar `Interface.is_up` a `Link.up`. | Un puerto `shutdown` aparece como enlace inactivo. |
| T10.11 | M-11 | Validar la salida de version contra regex por familia; si no coincide, `status="error"` con motivo; soportar `enable secret` en el inventario. | `% Permission denied` deja el equipo en error, no en `ok` con 0 interfaces. |
| T10.12 | M-12 | `get_output` falla de forma explicita si falta el fixture; el equipo queda `status="error"`. | Un fixture borrado no degrada el escaneo en silencio. |
| T10.13 | E-05b, M-09 | Regenerar la semilla CVE: 11 CVE (faltan CVE-2024-47575 y CVE-2021-29143), anadir CPE de Huawei, `fixed_version` correcto, clave `ios` en `advisories.json`, `reviewed_at`. | ACC-CISCO-02 (IOS 15.2) recibe aviso de firmware pendiente; Huawei recibe CVE real. |

Dependencias: T10.0 antes que cualquier cambio de regla; T10.4 y T10.6 antes que la revision del
numero de hallazgos del lab (el numero de alertas cambiara: recalibrar el README con el valor real).
Commit: `feat(fase-10): motor de deteccion fiel, sin falsos positivos ni falsos negativos`.

### Fase 11 — Escala y persistencia

Objetivo: que un escaneo de red real quepa en una jornada y que la base de datos sobreviva al uso.

| Tarea | Hallazgo | Contenido | Criterio de salida |
|---|---|---|---|
| T11.1 | E-01b | Una sesion SSH por equipo (reutilizar `session` en vez de abrir una por comando) y `asyncio.gather` con semaforo de 8-16 equipos; `conn_timeout` menor con reintento. | Mismo numero de comandos; wall-clock divided por el factor de concurrencia. |
| T11.2 | E-02b | Despachar por `spec.method`: implementar el camino REST y NETCONF, o rechazar con 400 los metodos no soportados y alinear README y ARQUITECTURA. Nunca hacer SSH a un puerto de API. | `method: restapi` con puerto 443 no intenta SSH; el metodo no soportado devuelve 400. |
| T11.3 | E-02b | Tests de los tres transportes con dobles: `SafeHttpClient` (POST bloqueado, `Authorization`, timeouts), `SafeSshSession` (bloquea escritura antes del handshake), `SafeNetconfSession` (hostkey). | Cobertura > 0 % en los tres transportes (hoy 0 %). |
| T11.4 | E-03b | `load_inventory` lee `netmiko_device_type`, `verify_ssl` y valida que las variables de entorno existan (fallo rapido si faltan). | El `device_type` del YAML llega a netmiko; sin credencial el error es explicito. |
| T11.5 | E-04b | Migraciones con `user_version`; indices en `neighbors`, `firewall_policies`, `cve_alerts`; lock de escritura por operacion (no global) para que un `save_snapshot` no bloquee los GET; politica de retencion (p. ej. ultimos N snapshots + purga). | La base existente migra sin perder datos; `EXPLAIN QUERY PLAN` usa los indices; las consultas de snapshot son O(log n). |
| T11.6 | E-05b | `refresh_from_nvd` cachea de verdad (entradas completas con vendor/producto/rangos), `cache_cves` se lee, filtro por producto y KEV, y **respetar el limite de NVD**: 5 peticiones/30 s sin clave y 50/30 s con clave, con 6 s de pausa entre peticiones. | El refresh no se pierde al reiniciar; no se supera el rate limit (429 controlados). |
| T11.7 | E-05b | `verify_cve_seed.py`: CPE por entrada (compartido con el generador), comparacion de `affected_ranges`, flag `--seed`, y copia local de las respuestas crudas para revalidar **sin red**. | `python scripts/verify_cve_seed.py` falla si un rango local no aparece en NVD; funciona offline. |
| T11.8 | — | Benchmark reproducible: escaneo simulado con N equipos y de un escaneo real de 10 equipos; tiempo por equipo y por comando. | Tabla de tiempos versionada en el repositorio. |
| T11.9 | — | Restaurar el ultimo snapshot desde SQLite al arrancar (hoy el arranque re-escanea siempre y `NETSEC_MODE` se ignora). | `GET /api/topology` responde 200 tras reiniciar sin re-escanear; el arranque respeta el modo configurado. |

Dependencias: T11.1 requiere T11.3 (dobles de transporte) para poder probarse sin hardware.
Commit: `feat(fase-11): escaneo concurrente, migraciones y base con retencion`.

> **Estado: ejecutada (2026-12-26).** Las nueve tareas estan implementadas:
> escaneo concurrente con semaforo (`backend/engine/concurrency.py`), una sesion SSH
> por equipo con reintentos solo ante fallo de red, despacho por metodo con **400**
> para los metodos no admitidos, inventario validado (`netmiko_device_type`,
> `verify_ssl` y credenciales obligatorias), esquema versionado con
> `PRAGMA user_version` (migracion 0 -> 1 sin perder datos), indices de snapshot,
> escritura que no bloquea las lecturas, retencion por purga en cascada, cache de
> NVD completa con limite de peticiones y revalidacion offline de la semilla, y
> arranque que restaura el ultimo snapshot en vez de re-escanear la red.
> Los tiempos medidos quedan versionados en `BENCHMARKS.md`.

### Fase 12 — Preparar el rollout a clientes

Objetivo: que un tecnico pueda llevar la plataforma a una red real con un procedimiento repetible.

| Tarea | Hallazgo | Contenido | Criterio de salida |
|---|---|---|---|
| T12.1 | C-01 | TLS opcional (`uvicorn --ssl-keyfile/--ssl-certfile`) y aviso en el arranque si se sirve fuera de `127.0.0.1` sin TLS; `db_path` e `inventory_path` resueltos contra `PROJECT_ROOT`. | Arranque desde otro directorio usa la base y el inventario correctos. |
| T12.2 | C-02 | Guia de puesta en produccion: usuario de **solo lectura** por familia (Cisco privilege 1 (network-operator), Fortinet perfil de solo lectura, Huawei nivel 3, Aruba rol de solo lectura, MikroTik `policy read` + `rest-api`), piloto con un equipo antes del rollout, ventana de cambio y checklist de rollback. | Guia en `README.md` con los comandos exactos por familia. |
| T12.3 | C-02 | Test parametrizado: los comandos de solo lectura que la guia recomienda **pasan** `check_cli` en su familia. | La guia y la politica no se contradicen. |
| T12.4 | C-05 | Exportacion de informe (HTML/PDF) con evidencia, severidad y remediacion por equipo, para entrega al cliente; y vista de tendencia comparando snapshots (drift). | Informe generado desde un snapshot del lab, con secciones por equipo. |
| T12.5 | C-03 | CI en GitHub Actions: `pytest`, `node --check` de los modulos ES, `ruff`, `mypy`; `ruff`/`mypy`/`pytest-cov` en `requirements-dev.txt`; Dependabot; `pre-commit`. | CI en verde sobre el HEAD actual y detecta el worktree rojo de hoy. |
| T12.6 | C-05 | `ruff` y `mypy` limpios: hoy `ruff` ya encuentra 2 imports muertos (`compare_versions` en `cve_checker.py:14`, `Severity` en `analyzers/cve_update.py:9`) y el docstring duplicado. | Cero hallazgos del linter. |
| T12.7 | C-05 | Versionado de la API: `/api/v1/...` con alias compatible, o campo `api_version` en `/api/health` y politica de deprecacion documentada. | El cliente puede fijarse a una version. |
| T12.8 | C-04 | Documentacion final coherente: README, PLAN_DESARROLLO (bitacora 7-12), ARQUITECTURA (modelo de datos con los enums ampliados, contrato de API con token), VENDOR_KNOWLEDGE_BASE (plataformas y CVEs nuevos). | `tests/test_docs.py` valida conteos y rutas contra el codigo. |

> **Estado: ejecutada (2026-12-27).** Las ocho tareas estan implementadas y la suite
> queda en verde. Decisiones que cambian lo previsto:
>
> - **T12.1**: TLS lo termina uvicorn, no la app. La app valida al arrancar que
>   `NETSEC_SSL_KEYFILE` y `NETSEC_SSL_CERTFILE` apunten a ficheros legibles, avisa
>   (WARNING) si se enlaza fuera de bucle local sin TLS y **aborta** el arranque con
>   `NETSEC_REQUIRE_TLS=1` o si el TLS esta a medias.
> - **T12.2**: el plan pedia privilege 15 en Cisco, que es administracion
>   completa: se corrige a **privilege 1** (network-operator), que es el unico
>   nivel que puede ejecutar los comandos `show` del motor y nada mas. Los comandos
>   de la guia se separan en dos clases: los que aplica una
>   persona (`setup`) y los que envia el motor (`commands`, todos pasan
>   `check_cli`). La fuente unica es `data/production_profiles.yaml`; la seccion 12
>   del README lo reproduce y `tests/test_production_guide.py` impide que se separen.
>   Palo Alto queda en `excluded_families`: no hay transporte de solo lectura para
>   PAN-OS, asi que no se documenta como si lo hubiera.
> - **T12.4**: el informe es **HTML autocontenido** (sin CDN y sin dependencias
>   nuevas, imprimible a PDF desde el navegador) en lugar de un PDF binario, que
>   habia exigido una dependencia de terceros. La tendencia reutiliza el calculo de
>   `/api/drift` y lo enriquece con el detalle de interfaces, enlaces y hallazgos.
> - **T12.5**: los linters viven **dentro del venv del proyecto** y van pineados en
>   `requirements-dev.txt`. La CI tiene tres trabajos (`python`, `frontend`,
>   `contrato`).
> - **T12.6**: `ruff` (reglas E,F,I,B,UP,C4,SIM,RUF) y `mypy` quedan limpios; el
>   tipado del estado global (`AppState.graph`, `ScanResult`) y de los transportes
>   se corrigio, no se silencio con `# type: ignore`.
> - **T12.7**: el prefijo `/api/v1` se implementa como **alias** por middleware
>   (`/api/v1/...` se reescribe a `/api/...`): las rutas viejas no se rompen.
> - **T12.8**: `tests/test_docs.py` se **extiende** con siete comprobaciones de
>   coherencia (rutas del README contra el OpenAPI, variables contra el codigo,
>   conteos contra el motor, atributos `data-*`, bitacora 8-12 y modo de solo
>   lectura) en vez de sobrescribirlo.

Dependencias: T12.4 necesita T10.0 (matriz) y T11.5 (historial de snapshots).
Commit: `feat(fase-12): guia de produccion, informes, CI y documentacion final`.

### Fase 13 — Servicios e infraestructura por equipo

Objetivo: que cada equipo declare **los servicios que levanta** y **la
infraestructura que lo sostiene**, de modo que el informe que se entrega al
cliente diga no solo que hay una alerta, sino que hay una base de datos en
 PostgreSQL detras de un firewall, en una VM de vSphere, en un rack concreto.

| Tarea | Contenido | Criterio de salida |
|---|---|---|
| T13.1 | Modelo `DeviceService` y `DeviceInfrastructure`, con sus campos en `Device` y el parseo validado en `backend/core/services.py`. | Un servicio sin nombre, con puerto invalido o con exposicion desconocida se rechaza con un mensaje que nombra el equipo. |
| T13.2 | Bloques `services` e `infrastructure` por equipo en el inventario, con la guia en `inventory.example.yaml`. | El inventario carga los datos y el motor los lleva al `Device`. |
| T13.3 | Persistencia: columnas `services` e `infrastructure` en la tabla `devices` (esquema v2) y API. | `GET /api/devices/{id}` devuelve los servicios y la infraestructura; una base v1 se migra sin perder datos. |
| T13.4 | Interfaz (pestana "Servicios e Infraestructura" y contador en el inventario) e informe (seccion por equipo). | La ficha del equipo y el informe HTML muestran los servicios declarados. |

> **Estado: ejecutada (2026-12-27).** Las cuatro tareas estan implementadas.
> Decisiones que conviene tener presentes:
>
> - **Los datos son declarativos, no detectados.** La plataforma no sondea
>   puertos ni procesos: seria una comprobacion de red mas, con su propio
>   riesgo, y el modo de solo lectura del motor no la cubre. La fuente de
>   verdad es el inventario, que es auditable.
> - **El alcance es todos los equipos**, no solo los servidores: un firewall
>   expone servicios de gestion y un switch tiene interfaces, asi que el
>   modelo es uniforme y la ficha de cada activo queda completa.
> - **La infraestructura lleva tres cosas**: la tecnologia que lo hospeda, el
>   sistema operativo y la ubicacion fisica, que es lo que se necesita para
>   saber donde vive y sobre que corre cada equipo.
> - **El esquema de la base sube a v2.** Los snapshots antiguos se conservan y
>   un informe viejo se puede volver a generar con los servicios que tenia.
> - **La ficha se arma igual tras un reinicio.** Cuando el servidor arranca
>   restaurando el ultimo snapshot no hay escaneo en memoria, asi que los
>   servicios, la infraestructura y los metadatos del equipo se leen de lo
>   guardado. La ficha de un equipo restaurado no sale a medias.

---

## 5. Orden de ejecucion

```
Fase 8  (cierre de entrega)        Fase 9  (superficie de ataque)
   |                                     |
   +-------------------+-----------------+
                       |
              Fase 10 (precision del motor)
                       |
              Fase 11 (escala y persistencia)
                       |
              Fase 12 (rollout a clientes)
```

- **Fase 8** es la unica que desbloquea todo lo demas: sin frontend cargado no hay verificacion visual.
- **Fase 9** antes que **Fase 11/12**: no se expone a clientes una API sin token ni un inventario arbitrario.
- **Fase 10** antes que **Fase 11**: el numero de hallazgos y el peso del snapshot cambian al corregir las reglas.
- **Fase 11** y **Fase 12** pueden solaparse en el tiempo si se parte en dos personas, pero
  T12.4 (informes) depende de T11.5.

Esfuerzo estimado por fase (persona-dias, 1 senior): **8 → 1,5**, **9 → 3**, **10 → 4**, **11 → 4**, **12 → 3**.
Total ~15,5 persona-dias. La parte mas incierta es **Fase 9.4** (sanitizado) y **Fase 11.1** (sesiones SSH
reutilizadas): ambas exigen trabajo sobre hardware real o dobles fiables.

---

## 6. Verificacion por fase (comandos)

```powershell
# Suite completa
.venv\Scripts\python -m pytest -q
.venv\Scripts\python -m compileall backend scripts tests

# Sintaxis de los modulos ES del frontend
Get-ChildItem frontend\js\*.js | ForEach-Object { node --check $_.FullName }

# Politica de solo lectura (demostracion del bloqueo)
.venv\Scripts\python -c "from backend.core.safety import check_cli; check_cli('cisco','show version ; configure terminal')"

# API viva
.venv\Scripts\python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/health

# Verificacion visual por CDP (Chrome 159: --dump-dom y --screenshot ya no funcionan)
chrome --headless --remote-debugging-port=9222 --user-data-dir=artifacts/chrome-cdp-profile

# Datos CVE (opcional, requiere internet; respeta el limite de NVD)
.venv\Scripts\python scripts/seed_cve_db.py
.venv\Scripts\python scripts/verify_cve_seed.py
```

Criterio de salida comun a todas las fases: suite en verde, `compileall` limpio, cabecera de
seguridad intacta (CSP sin `unsafe-inline`), y ninguna escritura posible hacia un dispositivo.

---

## 7. Metricas de exito

| Metrica | Baseline | Objetivo |
|---|---|---|
| Suite pytest | 247/248 (1 rojo) | 100 % verde, con los casos nuevos de la matriz y de seguridad |
| Cobertura de transportes y copiloto | 0 % | > 80 % en `transports/` y `copilot/llm.py`; > 60 % global |
| Arranque con snapshot restaurado | re-escanea siempre | < 5 s y sin escaneo |
| Escaneo de 200 equipos Cisco | ~13 h estimado | < 30 min (sesion por equipo + concurrencia 8-16) |
| Falsos positivos de la matriz | sin medir | 0 en los casos negativos de T10.0 |
| Fugas de secreto | 4 patrones confirmados | 0 (test de regresion sobre BD, API y prompt) |
| Hallazgos de `ruff`/`mypy` | sin medir | 0 |
| Afirmaciones falsas en la documentacion | 5 confirmadas | 0 (test que valida conteos contra el codigo) |

---

## 8. Fuera de alcance (deliberadamente)

No se hacen en este ciclo: SNMPv3, driver completo de Palo Alto PAN-OS, multi-tenant o SaaS,
streaming del escaneo por WebSocket, sistema de plugins, migracion del frontend a un framework,
aplicacion movil. Quedan anotados como fases posteriores, con su justificacion, para que la
decision sea explicita y no un olvido.

---

## 9. Riesgos

| Riesgo | Impacto | Mitigacion |
|---|---|---|
| Corregir reglas rompe la deteccion de las 18 fallas | Perdida de cobertura | Matriz golden (T10.0) antes de tocar nada; el recalculo de conteos se hace al final de la fase |
| El trabajo de frontend sin commitear se pisa | Se pierde trabajo previo | Commit intermedio "chore: guarda el rediseño antes de cablearlo" al inicio de la Fase 8 |
| El modo real no se puede validar (sin hardware) | Correcciones a ciegas | Dobles de transporte (T11.3) + piloto documentado (T12.2) con un equipo real antes del rollout |
| NVD no disponible o con rate limit | Seed sin CVE fresco | Cache local de respuestas crudas y verificacion offline (T11.7) |
| El sanitizado agresivo rompe el analisis de config | Falsos negativos nuevos | Enmascarar el valor conservando la clave, con test de round-trip del parser |

---

## 10. Anexo — Referencias externas

- **NVD, limite de peticiones**: 5 peticiones en una ventana de 30 s sin clave y 50 con clave;
  se recomienda pausar 6 s entre peticiones y usar `lastModStartDate`/`lastModEndDate` para
  actualizar en lugar de recargar todo. Fuente: <https://nvd.nist.gov/developers/start-here> y
  <https://nvd.nist.gov/developers/vulnerabilities>.
- **CIS Controls v7.1, Control 11** ("Secure Configuration for Network Devices"): exige comparar la
  configuracion de los equipos contra una configuracion segura de referencia, detectar desviaciones,
  gestionar los dispositivos con sesiones cifradas y mantener las actualizaciones de firmware al dia.
  Es el marco natural para las reglas `cli_hardening`, `firewall_policy` y `cve_update`, y para el
  requisito de auditar en vez de modificar. Fuente:
  <https://downloads.cisecurity.org/controls/CIS-Controls-Version-7-1.pdf>.
- **CIS Benchmarks** (guia por tecnologia, con niveles de perfil): el patron que sigue el motor para
  las reglas por familia y los perfiles L1/L2. Fuente: <https://www.cisecurity.org/cis-benchmarks/>.

## 11. Anexo — Hallazgos pendientes de verificacion propia

Todos los hallazgos de la seccion 3 fueron reproducidos o confirmados por ejecucion, salvo los
marcados como *por confirmar*, que provienen del analisis estatico y deben revalidarse al tocar
el modulo correspondiente: el coste exacto de la sesion SSH por comando con `conn_timeout=30 s`
(estimado, no medido contra hardware) y el tamano de la base por snapshot (~1,6 MB para 200 equipos,
estimado a partir del contenido por equipo).
