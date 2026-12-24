"""Verificacion del frontend con un navegador headless.

Levanta la API en un puerto libre, carga la interfaz en Chrome (o Edge) headless
y comprueba tres cosas:

1. que el frontend arranque (panel de diagnostico con data-ready=true y conteos
   iguales a los de la API);
2. que al seleccionar un equipo se abra el inspector;
3. que la pestana de configuracion CLI se renderice.

Un modulo ES que lanza al evaluarse aborta todo main.js: sin esta comprobacion
el fallo solo aparece al abrir el navegador.

Uso:
    python scripts/verify_frontend.py
    python scripts/verify_frontend.py --url http://127.0.0.1:8000
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]

BROWSER_CANDIDATES = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
]

DIAGNOSTICS_RE = re.compile(r"<div[^>]*id=\"diagnostics\"([^>]*)>")
INSPECTOR_RE = re.compile(r"<aside[^>]*id=\"inspector\"([^>]*)>")
CONFIG_RE = re.compile(r"<div[^>]*id=\"config-viewer\"([^>]*)>")
ATTR_RE = re.compile(r"data-([a-z\-]+)=\"([^\"]*)\"")


def find_browser() -> str | None:
    for candidate in BROWSER_CANDIDATES:
        if Path(candidate).exists():
            return candidate
    for name in ("chrome", "google-chrome", "chromium", "chromium-browser", "msedge"):
        found = shutil.which(name)
        if found:
            return found
    return None


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def get_json(url: str, timeout: float = 5.0) -> dict:
    with urllib.request.urlopen(url, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def wait_for_api(url: str, seconds: float = 45.0) -> bool:
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            get_json(url, timeout=2)
            return True
        except (urllib.error.URLError, OSError, ValueError):
            time.sleep(0.4)
    return False


def dump_dom(browser: str, url: str, profile: Path) -> str:
    """Chrome 159 ya no acepta --dump-dom en headless antiguo: se usa --headless=new."""
    result = subprocess.run(
        [
            browser,
            "--headless=new",
            "--disable-gpu",
            "--no-sandbox",
            f"--user-data-dir={profile}",
            "--virtual-time-budget=12000",
            "--dump-dom",
            url,
        ],
        capture_output=True,
        text=True,
        timeout=180,
    )
    return result.stdout


def read_attributes(dom: str, patron: re.Pattern) -> dict[str, str]:
    match = patron.search(dom)
    if not match:
        return {}
    return {key: value for key, value in ATTR_RE.findall(match.group(1))}


def verify(url: str | None = None) -> tuple[bool, list[str], dict[str, object]]:
    browser = find_browser()
    if not browser:
        return False, ["No se encontro Chrome ni Edge en esta maquina"], {}

    server: subprocess.Popen | None = None
    profile = Path(tempfile.mkdtemp(prefix="netsec-chrome-"))
    fallos: list[str] = []
    datos: dict[str, object] = {}
    try:
        if not url:
            port = free_port()
            url = f"http://127.0.0.1:{port}/"
            server = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "uvicorn",
                    "backend.main:app",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(port),
                ],
                cwd=str(PROJECT_ROOT),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        base = url.rstrip("/")
        if not wait_for_api(base + "/api/health"):
            return False, ["La API no respondio en el tiempo esperado"], datos

        topologia = get_json(base + "/api/topology")
        nodos = topologia.get("nodes", [])
        datos["api"] = {
            "nodes": len(nodos),
            "links": len(topologia.get("edges", [])),
            "alerts": len(topologia.get("findings", [])),
        }

        dom = dump_dom(browser, url, profile)
        diagnostico = read_attributes(dom, DIAGNOSTICS_RE)
        datos["diagnostics"] = diagnostico

        if diagnostico.get("ready") != "true":
            fallos.append("el frontend no arranco (data-ready distinto de true)")
        if diagnostico.get("errors") != "0":
            fallos.append("el frontend reporto errores: " + str(diagnostico.get("errors")))
        for clave in ("nodes", "links", "alerts"):
            valor = diagnostico.get(clave)
            esperado = datos["api"][clave]
            if valor is None or int(valor) != esperado:
                fallos.append(f"{clave}: el DOM dice {valor} y la API dice {esperado}")

        if not nodos:
            fallos.append("la API no devolvio nodos: no se puede verificar el inspector")
            return not fallos, fallos, datos

        equipo = nodos[0]["id"]
        dom_seleccion = dump_dom(browser, base + "/?select=" + equipo, profile)
        inspector = read_attributes(dom_seleccion, INSPECTOR_RE)
        datos["inspector"] = inspector
        if inspector.get("inspector-open") != "true":
            fallos.append("el inspector no se abrio al seleccionar el equipo " + equipo)

        dom_config = dump_dom(browser, base + "/?select=" + equipo + "&tab=config", profile)
        config = read_attributes(dom_config, CONFIG_RE)
        datos["config_viewer"] = config
        if config.get("rendered") != "true":
            fallos.append("la pestana de configuracion CLI no se renderizo")

        return not fallos, fallos, datos
    finally:
        if server is not None:
            server.terminate()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
        shutil.rmtree(profile, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Verifica que el frontend arranca en un navegador real")
    parser.add_argument("--url", default=None, help="URL de una instancia ya levantada")
    args = parser.parse_args()

    ok, fallos, datos = verify(args.url)
    print("Verificacion del navegador:", json.dumps(datos, ensure_ascii=False))
    if ok:
        print("OK: el frontend arranco, el inspector abre y la configuracion se renderiza.")
        return 0
    for fallo in fallos:
        print("FALLO:", fallo)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
