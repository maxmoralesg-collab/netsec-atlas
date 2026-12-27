"""Verificacion de las interacciones del frontend con Chrome DevTools Protocol.

El script abre la interfaz en un navegador headless controlado por CDP y comprueba
que los controles cableados en la Fase 8 responden: el rail de secciones, el
copiloto de la columna derecha, los botones del inspector, la barra del mapa, el
re-escaneo del laboratorio y el buscador con retardo. Desde la Fase 12 comprueba
ademas la vista de tendencia (comparacion de dos snapshots).

Es una comprobacion de humo del cableado: si un id se desincroniza o un modulo
deja de ejecutarse, el control deja de responder.

Uso:
    python scripts/verify_interactions.py
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

from cdp import Navegador
from verify_frontend import find_browser, free_port, wait_for_api

ESPERAR_LISTO = """
(function () {
  var listo = document.getElementById('diagnostics');
  return listo && listo.dataset.ready === 'true' && document.querySelectorAll('.device-item').length > 0;
})()
"""

COMPROBACIONES = [
    (
        "el rail muestra la seccion de alertas",
        """
        (function () {
          document.querySelector('#left-rail .rail-btn[data-section="alerts"]').click();
          var activa = document.querySelector('#left-sections .section[data-section="alerts"]');
          var otras = document.querySelectorAll('#left-sections .section[hidden]');
          return activa && !activa.hidden && activas(otras);
          function activas(lista) { return lista.length === 3; }
        })()
        """,
    ),
    (
        "el inventario lista los 9 equipos con icono",
        """
        (function () {
          var items = document.querySelectorAll('#device-list .device-item');
          var conIcono = document.querySelectorAll('#device-list .device-item img.device-icon');
          return items.length === 9 && conIcono.length === 9 &&
            document.getElementById('rail-device-count').textContent === '9';
        })()
        """,
    ),
    (
        "el mapa dibuja los nodos con posicion",
        """
        (function () {
          if (!window.__NETSEC__ || !window.__NETSEC__.map) { return false; }
          var nodos = window.__NETSEC__.map.cy.nodes();
          if (nodos.length !== 9) { return false; }
          var dibujados = 0;
          nodos.forEach(function (nodo) {
            var p = nodo.position();
            if (p && (p.x !== 0 || p.y !== 0)) { dibujados += 1; }
          });
          return dibujados === nodos.length;
        })()
        """,
    ),
    (
        "el copiloto abre y cierra en la columna derecha",
        """
        (function () {
          document.getElementById('open-copilot').click();
          var panel = document.getElementById('copilot-panel');
          var modo = document.getElementById('inspector').dataset.inspectorMode;
          var abierto = !panel.hidden && modo === 'copilot';
          document.getElementById('copilot-close').click();
          var cerrado = panel.hidden && document.getElementById('inspector').dataset.inspectorMode === 'device';
          return abierto && cerrado;
        })()
        """,
    ),
    (
        "el panel derecho se cierra y se reabre",
        """
        (function () {
          document.getElementById('inspector-close').click();
          var cerrado = document.getElementById('workspace').dataset.right === 'closed';
          document.getElementById('reopen-inspector').click();
          var abierto = document.getElementById('workspace').dataset.right === 'normal';
          return cerrado && abierto;
        })()
        """,
    ),
    (
        "la barra del mapa cambia el zoom y reorganiza",
        """
        (function () {
          if (!window.__NETSEC__ || !window.__NETSEC__.map) { return false; }
          var cy = window.__NETSEC__.map.cy;
          var antes = cy.zoom();
          document.getElementById('map-zoom-in').click();
          var despues = cy.zoom();
          document.getElementById('map-layout').click();
          return despues > antes;
        })()
        """,
    ),
    (
        "el buscador filtra el mapa con retardo",
        """
        (function () {
          var entrada = document.getElementById('search-input');
          entrada.value = 'SRV-APP-LNX01';
          entrada.dispatchEvent(new Event('input'));
          var visibles = function () {
            return document.querySelectorAll('#cy canvas').length > 0;
          };
          return new Promise(function (resolver) {
            setTimeout(function () {
              var ocultos = 0;
              var total = 0;
              var nodos = window.__NETSEC__.map.cy.nodes();
              nodos.forEach(function (nodo) {
                total += 1;
                if (nodo.hasClass('filtered-out')) { ocultos += 1; }
              });
              resolver(total > 0 && ocultos === total - 1 && visibles());
            }, 700);
          });
        })()
        """,
    ),
    (
        "el re-escaneo del laboratorio se completa",
        """
        (function () {
          document.getElementById('rescan-button').click();
          return new Promise(function (resolver) {
            var limite = Date.now() + 30000;
            var revisar = function () {
              var texto = document.getElementById('scan-status').textContent;
              if (texto.indexOf('Escaneo listo') === 0) { resolver(true); return; }
              if (texto.indexOf('Error') === 0) { resolver(false); return; }
              if (Date.now() > limite) { resolver(false); return; }
              setTimeout(revisar, 200);
            };
            revisar();
          });
        })()
        """,
    ),
    (
        "la ficha del equipo muestra sus servicios y su infraestructura",
        """
        (function () {
          if (!window.__NETSEC__ || !window.__NETSEC__.selectDevice) { return false; }
          window.__NETSEC__.selectDevice('SRV-APP-LNX01');
          return new Promise(function (resolver) {
            var limite = Date.now() + 20000;
            var revisar = function () {
              var boton = document.querySelector('#inspector-tabs .tab[data-tab="services"]');
              if (boton) {
                boton.click();
                var panel = document.getElementById('tab-panel');
                var filas = panel.querySelectorAll('table.compare tr');
                var texto = panel.textContent || '';
                // Una fila de cabecera mas las cuatro filas del servidor.
                resolver(filas.length === 5 && texto.indexOf('vmware') !== -1);
                return;
              }
              if (Date.now() > limite) { resolver(false); return; }
              setTimeout(revisar, 200);
            };
            revisar();
          });
        })()
        """,
    ),
    (
        "la vista de tendencia abre y compara dos snapshots",
        """
        (function () {
          document.getElementById('open-trend').click();
          return new Promise(function (resolver) {
            var limite = Date.now() + 20000;
            var revisar = function () {
              var panel = document.getElementById('trend-panel');
              var cuerpo = document.getElementById('trend-body');
              var diag = document.getElementById('diagnostics');
              if (panel && !panel.hidden && cuerpo) {
                var chips = document.querySelectorAll(
                  '#trend-base-chips .chip, #trend-target-chips .chip'
                ).length;
                var marcado = diag ? diag.dataset.trend : null;
                var activoBase = document.querySelectorAll('#trend-base-chips .chip.active');
                var activoHasta = document.querySelectorAll('#trend-target-chips .chip.active');
                var tarjetas = document.querySelectorAll('#trend-body .compare-card').length;
                if (chips > 0 && marcado !== null && marcado !== 'false' &&
                    activoBase.length === 1 && activoHasta.length === 1 &&
                    activoBase[0].textContent !== activoHasta[0].textContent &&
                    tarjetas > 0) {
                  resolver(true);
                  return;
                }
                if (chips === 0 && cuerpo.querySelector('p.notice')) {
                  resolver(true);
                  return;
                }
              }
              if (Date.now() > limite) {
                resolver(false);
                return;
              }
              setTimeout(revisar, 200);
            };
            revisar();
          });
        })()
        """,
    ),
]


def verificar(
    url: str | None = None, captura: str | None = None
) -> tuple[bool, list[str], list[tuple[str, object]]]:
    navegador = find_browser()
    if not navegador:
        return False, ["No se encontro Chrome ni Edge en esta maquina"], []

    servidor = None
    base = ""
    if not url:
        puerto = free_port()
        base = f"http://127.0.0.1:{puerto}"
        servidor = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1", "--port", str(puerto)],
            cwd=str(PROJECT_ROOT),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    else:
        base = url.rstrip("/")

    fallos: list[str] = []
    detalle: list[tuple[str, object]] = []
    control = None
    try:
        if not wait_for_api(base + "/api/health"):
            return False, ["La API no respondio en el tiempo esperado"], []
        control = Navegador(navegador, base + "/")
        limite = time.time() + 40
        while time.time() < limite:
            if control.evaluar(ESPERAR_LISTO):
                break
            time.sleep(0.5)
        else:
            return False, ["El frontend no quedo listo en el navegador"], []

        for nombre, expresion in COMPROBACIONES:
            try:
                valor = control.evaluar(expresion, esperar_promesa=True)
            except RuntimeError as exc:
                fallos.append(f"{nombre}: error de JavaScript ({exc})")
                detalle.append((nombre, "error"))
                continue
            detalle.append((nombre, valor))
            if valor is not True:
                fallos.append(f"{nombre}: el control no respondio como se espera (valor: {valor})")
        if captura:
            control.capturar(captura)
            detalle.append((f"captura de pantalla ({captura})", True))
        return not fallos, fallos, detalle
    finally:
        if control is not None:
            control.cerrar()
        if servidor is not None:
            servidor.terminate()
            try:
                servidor.wait(timeout=10)
            except subprocess.TimeoutExpired:
                servidor.kill()


def main() -> int:
    parser = argparse.ArgumentParser(description="Verifica las interacciones del frontend con CDP")
    parser.add_argument("--url", default=None, help="URL de una instancia ya levantada")
    parser.add_argument(
        "--screenshot", default=None, help="Ruta del PNG que se captura con la pagina cargada"
    )
    args = parser.parse_args()

    ok, fallos, detalle = verificar(args.url, args.screenshot)
    for nombre, valor in detalle:
        print(("OK   " if valor is True else "FALLO") + f" {nombre} ({valor})")
    if ok:
        print("OK: todas las interacciones respondieron.")
        return 0
    for fallo in fallos:
        print("FALLO:", fallo)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
