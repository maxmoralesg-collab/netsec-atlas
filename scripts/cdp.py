"""Cliente minimo de Chrome DevTools Protocol.

Abre el navegador en modo headless, se conecta al target de DevTools por
WebSocket y permite ejecutar JavaScript en la pagina y capturar pantallazos.

 Vive aparte de los scripts de verificacion para que estos no superen el
limite de unas 400 lineas que fija `AGENTS.md`.

Uso:
    from cdp import Navegador
"""

from __future__ import annotations

import base64
import contextlib
import json
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path

from verify_frontend import free_port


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
        with contextlib.suppress(OSError):
            self.socket.close()


class Navegador:
    """Navegador headless controlado por CDP."""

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
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{self.puerto}/json/list", timeout=3
                ) as r:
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
        with contextlib.suppress(OSError, ConnectionError):
            self.ws.close()
        self.proceso.terminate()
        try:
            self.proceso.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proceso.kill()
        shutil.rmtree(self.perfil, ignore_errors=True)
