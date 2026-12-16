# AGENTS.md — NetSec Atlas

Reglas obligatorias para cualquier modificacion en este repositorio.

## 1. Stack
- Python 3.13+ con type hints. Backend en backend/, frontend estatico en frontend/.
- Dependencias pineadas en requirements.txt y requirements-dev.txt. No agregar dependencias
  sin justificar en PLAN_DESARROLLO.md.
- Frontend sin frameworks ni build step: HTML5, CSS3 y JavaScript ES Modules nativo.

## 2. Seguridad (no negociable)
- Modo **estrictamente solo lectura** hacia los equipos. Todo comando saliente pasa por
  backend/core/safety.py antes de ejecutarse. Todo HTTP saliente pasa por SafeHttpClient,
  que solo admite GET y HEAD.
- Prohibido registrar o versionar secretos. Credenciales solo en .env (ignorado por Git) o
  variables de entorno. La configuracion extraida se sanitiza antes de persistir, mostrar o
  enviar al LLM.
- La remediacion sugerida nunca se ejecuta: se muestra para que el operador la aplique.
- XSS: todo dato dinamico en el frontend se inserta con textContent o con el helper
  escapeHtml de frontend/js/api.js. Prohibido innerHTML con datos del backend.

## 3. Convenciones
- Imports locales siempre con extension .py explicita en los modulos de paquete.
- Las rutas validan sus parametros y responden 400 o 404 con mensajes semanticos, sin
  exponer trazas internas.
- Cada modulo tiene una responsabilidad unica. Si un archivo supera unas 400 lineas, es
  señal de que hay que dividirlo.

## 4. Verificacion obligatoria
- Antes de dar cualquier tarea por completada: python -m compileall backend scripts tests y
  python -m pytest -q en verde.
- La suite debe crecer con cada funcionalidad nueva. Un bug corregido lleva test de
  regresion.
- Verificacion visual del frontend con Chrome headless: --dump-dom y --screenshot contra
  127.0.0.1:8000, comprobando data-nodes, data-errors y el inspector con ?select=DEVICE_ID.

## 5. Git
- Un commit por fase o por grupo de cambios coherentes. Sin push salvo peticion explicita
  del usuario.
- Nunca commitear .env, *.db, .venv/ ni artifacts/.
