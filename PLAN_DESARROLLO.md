# PLAN DE DESARROLLO — NetSec Atlas

Plataforma de auditoria de red en modo **estrictamente solo lectura** para Cisco, Fortinet,
Huawei, HPE Aruba y MikroTik. Descubre topologia, construye un mapa grafico interactivo y
detecta incompatibilidades entre vecinos, bucles L2/L3, brechas de hardening, CVEs y firmware
pendiente.

Regla de oro: **la plataforma nunca escribe en un dispositivo**. Toda remediacion propuesta se
muestra como texto para que el operador la ejecute manualmente.

---

## 1. Principios de ejecucion

1. Las fases se ejecutan en orden estricto. No se avanza a la fase N+1 sin que la prueba de
   salida de la fase N este en verde.
2. Cada fase cierra con: suite de tests en verde, python -m compileall sin errores sobre el
   paquete backend, y un commit de Git con mensaje feat(fase-N).
3. El modo mock_lab es la superficie de validacion. El modo real se implementa completo pero
   se prueba con transportes simulados: no se hacen conexiones salientes a equipos.
4. Cero secretos en logs, frontend o repositorio. Las credenciales viven solo en .env
   (ignorado por Git) o en variables de entorno del proceso.

---

## 2. Estructura del repositorio

~~~
backend/
  core/        safety.py (allowlist read-only), config.py, logging.py, versioning.py
  models/      schemas.py (modelo normalizado Pydantic v2)
  drivers/     base.py, registry.py, cisco.py, fortinet.py, huawei.py, aruba.py,
               mikrotik.py, paloalto.py + transports/ (rest.py, netconf.py, ssh.py)
  mock_lab/    chile_corp_topology.json, fixtures/ por equipo, loader.py
  engine/      topology_builder.py, auditor.py, cve_checker.py, remediation.py,
               scanner.py, analyzers/ (incompatibility, loops, cli_hardening,
               firewall_policy, cve_update)
  db/          storage.py, schema.sql
  api/         main.py, deps.py, routes_*.py
  copilot/     agent.py, llm.py, prompts.py
frontend/      index.html, css/styles.css, js/*.js, vendor/cytoscape.min.js
scripts/       seed_cve_db.py, verify_cve_seed.py
tests/         test_docs, test_safety, test_drivers, test_topology, test_auditor,
               test_cve_checker, test_api, test_mock_lab
data/          cve_seed.json (generado), advisories.json
~~~

---

## 3. Fases, tareas y criterios de salida

### Fase 0 — Planificacion y contratos
- **T0.1** Estructura de directorios y entorno virtual (.venv con Python 3.13).
- **T0.2** PLAN_DESARROLLO.md, ARQUITECTURA.md, VENDOR_KNOWLEDGE_BASE.md.
- **T0.3** AGENTS.md propio, requirements.txt, requirements-dev.txt, .env.example,
  .gitignore, inventory.example.yaml.
- **T0.4** git init y primer commit.
- **Salida**: los tres documentos existen con las secciones exigidas y tests/test_docs.py
  pasa.

### Fase 1 — Conectividad segura, drivers Top-5 y mock lab
- **T1.1** backend/core/safety.py: denylist anclada, allowlist por familia, normalizacion,
  anti-smuggling, sanitizador de secretos.
- **T1.2** backend/core/versioning.py, config.py, logging.py.
- **T1.3** backend/models/schemas.py con el modelo normalizado.
- **T1.4** backend/drivers/: base.py, registry.py, los 5 drivers y paloalto.py (stub).
- **T1.5** backend/drivers/transports/: rest.py (solo GET), netconf.py, ssh.py.
- **T1.6** backend/mock_lab/: topologia JSON y fixtures de los 7 equipos en sintaxis real.
- **Salida**: tests/test_safety.py (bloquea 100% de las escrituras, metodos HTTP no GET,
  smuggling y secretos) y tests/test_drivers.py (los 5 drivers parsean sus fixtures).

### Fase 2 — Descubrimiento, topologia y persistencia
- **T2.1** backend/engine/topology_builder.py: normalizacion LLDP/CDP/MNDP, correlacion
  reciproca, inferencia de capa, subredes.
- **T2.2** backend/db/storage.py y schema.sql: snapshots, drift.
- **Salida**: tests/test_topology.py (7 nodos, 8 enlaces, 0 duplicados) y
  tests/test_mock_lab.py (round trip scanner > storage > graph).

### Fase 3 — Auditoria NetSec
- **T3.1** backend/engine/auditor.py y los 5 analizadores.
- **T3.2** backend/engine/remediation.py: plantillas de remediacion por fabricante.
- **T3.3** backend/engine/cve_checker.py, scripts/seed_cve_db.py,
  scripts/verify_cve_seed.py, data/advisories.json.
- **Salida**: tests/test_auditor.py (las 18 fallas inyectadas detectadas con ID y severidad
  exactos) y tests/test_cve_checker.py (rangos correctos, con casos negativos).

### Fase 4 — API REST y Copiloto
- **T4.1** backend/api/: rutas, middleware de seguridad, errores semanticos.
- **T4.2** backend/copilot/: modo determinista y modo LLM BYOK compatible con OpenAI.
- **Salida**: tests/test_api.py (200 con grafo integro, 400/404 correctos, headers).

### Fase 5 — Frontend
- **T5.1** frontend/index.html y css/styles.css (tema oscuro SOC/NOC).
- **T5.2** frontend/js/: mapa Cytoscape, filtros, inspector por pestanas, comparador de
  enlaces, drawer del copiloto, panel de diagnostico.
- **Salida**: verificacion en Chrome headless con 7 nodos, sin errores de consola, y el
  inspector abierto de forma determinista con el parametro ?select=DEVICE_ID.

### Fase 6 — Verificacion integral, tests y documentacion
- **T6.1** Suite completa en verde.
- **T6.2** README.md con arranque en modo lab e inventario real.
- **T6.3** Servidor en 127.0.0.1:8000 y verificacion visual con screenshot.
- **Salida**: pytest al 100% en verde, /api/health y /api/topology en 200, screenshot
  guardado y README revisado.

---

## 4. Matriz de fallas inyectadas del mock lab

| ID | Falla | Ubicacion | Categoria | Severidad |
|---|---|---|---|---|
| F-01 | VLAN nativa de trunk 1 contra 99 | enlace 3 | incompatibility | HIGH |
| F-02 | Allowed-VLAN divergentes | enlace 3 | incompatibility | MEDIUM |
| F-03 | MTU 1500 contra 9000 | enlace 3 | incompatibility | MEDIUM |
| F-04 | Velocidad y duplex divergentes | enlace 5 | incompatibility | MEDIUM |
| F-05 | Descubrimiento asimetrico | enlace 4 | incompatibility | LOW |
| F-06 | Timers y area OSPF divergentes | enlace 2 | incompatibility | HIGH |
| F-07 | Subred /30 inconsistente | enlace 7 | incompatibility | HIGH |
| F-08 | Conflicto STP PVST+ contra MSTP | enlace 3 | loop | CRITICAL |
| F-09 | Root Bridge en switch de acceso | ACC-CISCO-02 | loop | HIGH |
| F-10 | Acceso sin bpdu-guard ni loop-protect | ACC-ARUBA-01 | loop | MEDIUM |
| F-11 | Ciclo L2 sin puerto bloqueado | grafo | loop | HIGH |
| F-12 | Telnet habilitado | ACC-CISCO-02 | cli_hardening | HIGH |
| F-13 | SNMP v2c con community publica | DIST-HUAWEI-01 | cli_hardening | HIGH |
| F-14 | WinBox y API expuestos en WAN | BRANCH-MK-02 | cli_hardening | CRITICAL |
| F-15 | DNS open resolver | RTR-ISP-MK01 | cli_hardening | MEDIUM |
| F-16 | Politica any-any sin UTM ni IPS | FW-EDGE-FORTI01 | firewall_policy | CRITICAL |
| F-17 | Administracion expuesta en WAN | FW-EDGE-FORTI01 | firewall_policy | HIGH |
| F-18 | CVE y firmware pendiente | 5 equipos | cve_update | CRITICAL a MEDIUM |

---

## 5. Bitacora de avance

| Fecha | Fase | Estado | Nota |
|---|---|---|---|
| 2026-12-15 | 0 | completada | Estructura, venv Python 3.13.14, documentos de planificacion |
| 2026-12-15 | 1 | completada | Safety harness de solo lectura, 5 drivers Top-5 con sus transportes, laboratorio de 7 equipos |
| 2026-12-15 | 2 | completada | Correlacion de enlaces por par de dispositivos, inferencia L2/L3, subredes, persistencia SQLite con WAL y drift |
| 2026-12-15 | 3 | completada | Registro F-01..F-18 con los 5 analizadores, remediacion por fabricante, verificador de CVEs con rangos NVD y KEV |
| 2026-12-15 | 4 | completada | API FastAPI con cabeceras de seguridad y errores semanticos, copiloto determinista y BYOK compatible con OpenAI |
| 2026-12-15 | 5 | completada | Mapa Cytoscape, inspector por pestanas, panel de alertas, drawer del copiloto y panel de diagnostico |
| 2026-12-15 | 6 | completada | Suite pytest en verde (231 casos), README y verificacion visual en Chrome headless por CDP |
| 2026-12-16 | 7 | completada | Roles server/host/cloud, vendor linux, driver Linux y dos nodos nuevos de laboratorio (servidor y nube ISP) |
| 2026-12-23 | 8 | completada | Cierre de la entrega: frontend cableado (rail, inventario y paneles), copiloto en la columna derecha, inspector con cabecera persistente, debounce en el buscador, suite en verde (257 casos) y verificacion de arranque en navegador real |
| 2026-12-26 | 9 | completada | Control de acceso a la API (cookie de sesion y token de API), origenes permitidos por el scope del servidor, inventario confinado y subredes autorizadas, sanitizado sin fugas, familia linux en la allowlist, NETCONF con verificacion de host key, suite en verde (327 casos) |
| 2026-12-26 | 10 | completada | Motor de deteccion fiel: matriz golden congelada (32 detecciones), analizadores aislados, versionado semantico y VRP, vecindad LLDP/CDP, estado de puerto STP, politica any-any con direcciones, veredicto de community SNMP, identificadores por hash, validacion Linux real (version y fixture), semilla de CVE con 12 entradas verificadas, bus de eventos de seguridad para el despliegue en servidor, suite en verde (428 casos) |
| 2026-12-26 | 11 | completada | Escala y persistencia: escaneo concurrente con semaforo, una sesion SSH por equipo, despacho por metodo (400 si no esta admitido), inventario validado, esquema versionado con migraciones e indices, escritura que no bloquea lecturas, retencion por purga, cache de NVD con limite de peticiones y verificacion offline de la semilla, arranque que restaura el ultimo snapshot, tabla de tiempos en BENCHMARKS.md |
| 2026-12-27 | 12 | completada | Rollout a clientes: arranque con TLS opcional y aviso (o aborto) si se sirve fuera de bucle local sin cifrar, rutas portables contra PROJECT_ROOT, guia de produccion por familia con usuario de solo lectura (fuente unica en data/production_profiles.yaml, validada comando por comando contra check_cli), informe HTML autocontenido por equipo y vista de tendencia, versionado del contrato con /api/v1 y cabecera X-API-Version, CI con ruff, mypy y pytest-cov mas Dependabot y pre-commit, suite en verde (635 casos) |
| 2026-12-27 | 13 | completada | Servicios e infraestructura por equipo: el inventario declara los servicios que levanta cada activo y la infraestructura que lo sostiene (plataforma, sistema operativo y ubicacion), el motor los valida y los lleva al modelo, la base sube al esquema v2 con las columnas services e infrastructure, y salen en la ficha del equipo, en la API y en el informe HTML, suite en verde (636 casos) |

### 5.1 Correcciones detectadas en la verificacion de Fase 6

Aplicadas al abrir la interfaz en un navegador real, con su propio commit:

- `backend/main.py` no exportaba `app`: el comando de arranque documentado fallaba con
  "Attribute app not found in module backend.main". Ahora reexporta la instancia y sirve
  con `uvicorn backend.main:app` o con `python -m backend.main`.
- La validacion del header `Origin` en los POST estaba documentada pero no implementada.
  Ahora una peticion que modifica estado con un origen distinto al del servidor responde 403.
- Los seis modulos ES del frontend empezaban con un docstring de Python (`"""..."""`), que es
  sintaxis invalida en JavaScript: el mapa no se dibujaba nunca. Tambien se corrigio el uso
  de `interface` como identificador, que es palabra reservada en modo estricto.
- Cytoscape inyecta una hoja de estilos que la CSP bloqueaba. Se autoriza con su hash
  sha256 en lugar de ceder con 'unsafe-inline'.
- `tests/test_frontend.py` agrega 9 casos que validan la sintaxis de los modulos ES con
  `node --check`, la ausencia de script y estilo inline, el grafo de imports y el hash de la CSP.

### 5.2 Correcciones detectadas en la verificacion de Fase 8

Detectadas al abrir la interfaz en un navegador real, con su propio commit:
- `frontend/js/copilot.js` buscaba `#copilot` y `#copilot-close`, ids que el rediseño del
  workspace dejo de publicar. El constructor lanzaba y, al instanciarse en el cuerpo del
  modulo, abortaba `main.js`: no se dibujaba el mapa ni las alertas.
- `panels.js` e `inventory.js` nunca se importaban. Las cuatro secciones del panel izquierdo
  nacen ocultas y solo `panels.js` las muestra: el buscador, los filtros y la lista de
  equipos quedaban inalcanzables.
- `inspector.js` vaciaba su propio cuerpo y con el la cabecera del HTML, que incluye el
  boton de cerrar: el panel derecho no se podia cerrar.
- El boton de reabrir vivia dentro del panel derecho, que se colapsa a 0 px: quedaba
  recortado e inusable.
- `.inspector-body` no tenia regla para `[hidden]`: el atributo no ocultaba nada porque la
  clase define `display: flex`.
- `scripts/verify_frontend.py` automatiza la comprobacion de arranque: levanta la API,
  carga la interfaz en Chrome headless y compara el DOM con la API. La suite ejecuta el
  mismo script, asi que un arranque roto rompe los tests.
