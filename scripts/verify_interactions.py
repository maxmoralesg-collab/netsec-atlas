"""Verificacion de las interacciones del frontend con Chrome DevTools Protocol.

El script abre la interfaz en un navegador headless controlado por CDP y comprueba
que los controles cableados en la Fase 8 responden: el rail de secciones, el
copiloto de la columna derecha, los botones del inspector, la barra del mapa, el
re-escaneo del laboratorio y el buscador con retardo.

Es una comprobacion de humo del cableado: si un id se desincroniza o un modulo
deja de ejecutarse, el control deja de responder.

Uso:
    python scripts/verify_interactions.py
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

from verify_frontend import find_browser, free_port, get_json, wait_for_api  # noqa: E402


class WebSocket:
    """Cliente WebSocket minimo, suficiente para el protocolo de DevTools."""

    def __init__(self, url: str) -> None:
        _, _, resto = url.partition("://")
        host_port, _, ruta = resto.partition("/")
        host, _, puerto = host_port.partition(":")
        self.socket = socket.create_connection((host, int(puerto)), timeout=30)
        clave = base64.b64encode(os.urandom(16)).decode("ascii")
        peticion = (
            f"GET /{ruta} HTTP/1.1\r\n"
            f"Host: {host_port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {clave}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.socket.sendall(peticion.encode("ascii"))
        self.buffer = b""
        while b"\r\n\r\n" not in self.buffer:
            trozo = self.socket.recv(4096)
            if not trozo:
                raise ConnectionError("El servidor WebSocket cerro la conexion")
            self.buffer += trozo
        cabecera, _, self.buffer = self.buffer.partition(b"\r\n\r\n")
        if b"101" not in cabecera.split(b"\r\n")[0]:
            raise ConnectionError("El servidor no acepto el upgrade a WebSocket")

    def _read(self, cantidad: int) -> bytes:
        while len(self.buffer) < cantidad:
            trozo = self.socket.recv(65536)
            if not trozo:
                raise ConnectionError("Conexion cerrada leyendo")
            self.buffer += trozo
        datos = self.buffer[:cantidad]
        self.buffer = self.buffer[cantidad:]
        return datos

    def send(self, texto: str) -> None:
        carga = texto.encode("utf-8")
        mascara = os.urandom(4)
        longitud = len(carga)
        cabecera = bytearray([0x81])
        if longitud < 126:
            cabecera.append(0x80 | longitud)
        elif longitud < 65536:
            cabecera.append(0x80 | 126)
            cabecera.extend(struct.pack(">H", longitud))
        else:
            cabecera.append(0x80 | 127)
            cabecera.extend(struct.pack(">Q", longitud))
        cabecera.extend(mascara)
        enmascarada = bytes(byte ^ mascara[i % 4] for i, byte in enumerate(carga))
        self.socket.sendall(bytes(cabecera) + enmascarada)

    def recv(self) -> str:
        while True:
            primero, segundo = self._read(2)
            opcode = primero & 0x0F
            longitud = segundo & 0x7F
            if longitud == 126:
                longitud = struct.unpack(">H", self._read(2))[0]
            elif longitud == 127:
                longitud = struct.unpack(">Q", self._read(8))[0]
            enmascarado = bool(segundo & 0x80)
            mascara = self._read(4) if enmascarado else b""
            carga = self._read(longitud)
            if enmascarado:
                carga = bytes(byte ^ mascara[i % 4] for i, byte in enumerate(carga))
            if opcode == 0x9:  # ping
                continue
            if opcode == 0x8:
                raise ConnectionError("El navegador cerro el WebSocket")
            return carga.decode("utf-8", errors="replace")

    def close(self) -> None:
        try:
            self.socket.close()
        except OSError:
            pass


class Navegador:
    def __init__(self, navegador: str, url: str) -> None:
        self.puerto = free_port()
        self.perfil = Path(tempfile.mkdtemp(prefix="netsec-cdp-"))
        self.proceso = subprocess.Popen(
            [
                navegador,
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                f"--user-data-dir={self.perfil}",
                f"--remote-debugging-port={self.puerto}",
                "--window-size=1600,1000",
                url,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.ws = WebSocket(self._target())
        self.contador = 0

    def _target(self) -> str:
        limite = time.time() + 30
        while time.time() < limite:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{self.puerto}/json/list", timeout=3) as r:
                    objetivos = json.loads(r.read().decode("utf-8"))
                for objetivo in objetivos:
                    if objetivo.get("type") == "page" and objetivo.get("webSocketDebuggerUrl"):
                        return objetivo["webSocketDebuggerUrl"]
            except (OSError, ValueError):
                pass
            time.sleep(0.4)
        raise TimeoutError("El navegador no publico ningun target de DevTools")

    def evaluar(self, expresion: str, esperar_promesa: bool = False):
        self.contador += 1
        identificador = self.contador
        self.ws.send(
            json.dumps(
                {
                    "id": identificador,
                    "method": "Runtime.evaluate",
                    "params": {
                        "expression": expresion,
                        "returnByValue": True,
                        "awaitPromise": esperar_promesa,
                    },
                }
            )
        )
        while True:
            mensaje = json.loads(self.ws.recv())
            if mensaje.get("id") != identificador:
                continue
            if "error" in mensaje:
                raise RuntimeError(mensaje["error"])
            resultado = mensaje.get("result", {}).get("result", {})
            if resultado.get("subtype") == "error":
                raise RuntimeError(resultado.get("description", "error de JavaScript"))
            return resultado.get("value")

    def capturar(self, ruta: str) -> str:
        """Captura la pantalla por CDP, con la pagina ya cargada."""
        import base64

        self.contador += 1
        identificador = self.contador
        self.ws.send(
            json.dumps(
                {
                    "id": identificador,
                    "method": "Page.captureScreenshot",
                    "params": {"format": "png", "captureBeyondViewport": False},
                }
            )
        )
        while True:
            mensaje = json.loads(self.ws.recv())
            if mensaje.get("id") != identificador:
                continue
            if "error" in mensaje:
                raise RuntimeError(mensaje["error"])
            datos = mensaje.get("result", {}).get("data", "")
            Path(ruta).write_bytes(base64.b64decode(datos))
            return ruta

    def cerrar(self) -> None:
        try:
            self.ws.close()
        except (OSError, ConnectionError):
            pass
        self.proceso.terminate()
        try:
            self.proceso.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proceso.kill()
        shutil.rmtree(self.perfil, ignore_errors=True)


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
