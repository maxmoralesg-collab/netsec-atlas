"""Verificacion de los criterios de aceptacion de la Fase 11.

Ejecuta cada criterio del plan y devuelve una tabla con el resultado. No es una
suite de tests (eso vive en tests/): es la comprobacion de entrega, la que se
pega en el informe de la fase.

Uso:
    .venv/Scripts/python scripts/verify_phase11.py
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

RESULTADOS: list[tuple[str, str, bool, str]] = []


def comprobar(tarea: str, criterio: str):
    """Envoltorio: registra el resultado del criterio."""

    def decorador(funcion):
        def envoltorio():
            try:
                detalle = funcion() or ""
                RESULTADOS.append((tarea, criterio, True, str(detalle)))
            except AssertionError as exc:
                RESULTADOS.append((tarea, criterio, False, str(exc)))
            except Exception as exc:  # pragma: no cover - fallo del propio chequeo
                RESULTADOS.append((tarea, criterio, False, f"{type(exc).__name__}: {exc}"))

        return envoltorio

    return decorador


# --------------------------------------------------------------------- T11.1


@comprobar("T11.1", "El escaneo concurrente divide el tiempo y no cambia los comandos")
def t11_1() -> str:
    from backend.core.config import get_settings
    from backend.engine import scanner as scanner_mod

    llamadas = {"n": 0}
    latencia = 0.2
    original = scanner_mod.Scanner._collect_one

    def _lento(self, spec):
        llamadas["n"] += 1
        time.sleep(latencia)
        return original(self, spec)

    scanner_mod.Scanner._collect_one = _lento
    try:
        specs = scanner_mod.mock_lab_specs()
        serie_scanner = scanner_mod.Scanner(concurrency=1)
        inicio = time.perf_counter()
        serie_scanner._collect(specs)
        serie = time.perf_counter() - inicio
        comandos_serie = llamadas["n"]
        llamadas["n"] = 0

        concurrente_scanner = scanner_mod.Scanner(concurrency=8)
        inicio = time.perf_counter()
        concurrente_scanner._collect(specs)
        concurrente = time.perf_counter() - inicio
        comandos_concurrente = llamadas["n"]
    finally:
        scanner_mod.Scanner._collect_one = original

    assert len(specs) >= 4, "hacen falta al menos 4 equipos para medir"
    assert comandos_serie == comandos_concurrente == len(specs), (
        f"los comandos cambian: {comandos_serie} en serie y {comandos_concurrente} concurrente"
    )
    assert serie > concurrente * 1.5, f"sin ganancia: serie {serie:.2f}s vs concurrente {concurrente:.2f}s"
    return (
        f"{len(specs)} equipos y {comandos_serie} comandos en ambos casos: "
        f"serie {serie:.2f}s -> concurrente {concurrente:.2f}s ({serie / concurrente:.1f}x)"
    )


# --------------------------------------------------------------------- T11.2


@comprobar("T11.2", "Un metodo no soportado devuelve 400 y restapi nunca abre SSH")
def t11_2() -> str:
    from fastapi.testclient import TestClient

    from backend.api.main import create_app
    from backend.core.config import get_settings

    settings = get_settings()
    inventario = Path(tempfile.gettempdir()) / "netsec_atlas_inv_metodo.yaml"
    inventario.write_text(
        "devices:\n"
        "  - id: FW-01\n"
        "    vendor: fortinet\n"
        "    host: 10.0.0.1\n"
        "    method: telnet\n",
        encoding="utf-8",
    )
    objeto = object.__setattr__
    objeto(settings, "inventory_dir", str(tempfile.gettempdir()))
    objeto(settings, "inventory_path", str(inventario))
    try:
        cabeceras = {}
        token = getattr(settings, "api_token", "")
        if token:
            cabeceras["X-NetSec-Token"] = token
        with TestClient(create_app()) as cliente:
            # La cookie de sesion se entrega al cargar la interfaz.
            cliente.get("/")
            respuesta = cliente.post(
                "/api/scan",
                json={"mode": "inventory", "force": True},
                headers=cabeceras,
            )
        assert respuesta.status_code == 400, f"se esperaba 400 y llego {respuesta.status_code}"
        detalle = respuesta.json().get("detail", "")
        assert "telnet" in detalle and "ssh" in detalle, f"mensaje poco claro: {detalle}"
        return f"400 con detalle: {detalle[:70]}"
    finally:
        if inventario.exists():
            inventario.unlink()


@comprobar("T11.2", "Con method restapi en el puerto 443 no se abre ninguna sesion SSH")
def t11_2b() -> str:
    from backend.core.safety import UnsupportedMethodError
    from backend.drivers.base import DeviceSpec
    from backend.drivers.cisco import CiscoDriver

    aperturas = {"n": 0}

    class SesionFalsa:
        def __init__(self, **kwargs):
            aperturas["n"] += 1

        def run(self, comando):
            return ""

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    import backend.drivers.transports.rest as rest_mod
    import backend.drivers.transports.ssh as ssh_mod

    class ClienteFalso:
        def __init__(self, **kwargs):
            pass

        def get(self, ruta, params=None):
            return {"ok": True}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    original_ssh = ssh_mod.SafeSshSession
    original_rest = rest_mod.SafeHttpClient
    try:
        ssh_mod.SafeSshSession = SesionFalsa
        rest_mod.SafeHttpClient = ClienteFalso
        spec = DeviceSpec(
            id="ACC-01",
            vendor="cisco",
            host="10.0.0.9",
            port=443,
            method="restapi",
            mode="real",
        )
        driver = CiscoDriver()
        driver.run_cli(spec, ["system/status"])
        assert aperturas["n"] == 0, "se abrio una sesion SSH con method restapi"
        return "0 conexiones SSH con method restapi en el puerto 443"
    finally:
        ssh_mod.SafeSshSession = original_ssh
        rest_mod.SafeHttpClient = original_rest


# --------------------------------------------------------------------- T11.3


@comprobar("T11.3", "Los tres transportes tienen cobertura (antes 0 %)")
def t11_3() -> str:
    from scripts.measure_transport_coverage import TRANSPORTES, _conteo_de, _lineas_ejecutables

    import trace as trace_mod
    import pytest

    trazador = trace_mod.Trace(count=1, trace=0)
    trazador.runfunc(pytest.main, ["tests/test_transports.py", "-q"])
    counts = trazador.results().counts
    detalles = []
    for relativo in TRANSPORTES:
        ruta = PROJECT_ROOT / relativo
        ejecutables = _lineas_ejecutables(ruta)
        conteo = _conteo_de(counts, ruta)
        ejecutadas = {linea for linea, veces in conteo.items() if veces > 0 and linea in ejecutables}
        porcentaje = 100.0 * len(ejecutadas) / max(1, len(ejecutables))
        assert porcentaje > 0, f"{relativo} sin cobertura"
        detalles.append(f"{ruta.name} {porcentaje:.1f} %")
    return ", ".join(detalles)


# --------------------------------------------------------------------- T11.4


@comprobar("T11.4", "El inventario pasa netmiko_device_type y verify_ssl, y falla si falta la credencial")
def t11_4() -> str:
    from backend.engine.scanner import load_inventory

    ruta = Path(tempfile.gettempdir()) / "netsec_atlas_inv_campos.yaml"
    ruta.write_text(
        "devices:\n"
        "  - id: ACC-01\n"
        "    vendor: cisco\n"
        "    host: 10.0.0.5\n"
        "    method: ssh\n"
        "    netmiko_device_type: cisco_xe\n"
        "    verify_ssl: false\n"
        "    username_env: NETSEC_USUARIO_QUE_NO_EXISTE\n"
        "    password_env: NETSEC_PASSWORD_QUE_NO_EXISTE\n",
        encoding="utf-8",
    )
    try:
        try:
            load_inventory(ruta)
        except ValueError as exc:
            mensaje = str(exc)
            assert "NETSEC_USUARIO_QUE_NO_EXISTE" in mensaje, f"no nombra la variable: {mensaje}"
            assert "ACC-01" in mensaje, f"no nombra el equipo: {mensaje}"
        else:
            raise AssertionError("no se lanzo error por credencial ausente")

        # Sin variables de credencial: los campos si llegan al DeviceSpec.
        ruta.write_text(
            "devices:\n"
            "  - id: ACC-01\n"
            "    vendor: cisco\n"
            "    host: 10.0.0.5\n"
            "    netmiko_device_type: cisco_xe\n"
            "    verify_ssl: false\n",
            encoding="utf-8",
        )
        specs = load_inventory(ruta)
        assert specs[0].extra["netmiko_device_type"] == "cisco_xe", "no llega netmiko_device_type"
        assert specs[0].extra["verify_ssl"] is False, "no llega verify_ssl"
        return "netmiko_device_type y verify_ssl llegan; la credencial ausente nombra variable y equipo"
    finally:
        if ruta.exists():
            ruta.unlink()


# --------------------------------------------------------------------- T11.5


@comprobar("T11.5", "La base migra sin perder datos y las consultas usan indice")
def t11_5() -> str:
    from backend.db.storage import Storage

    ruta = Path(tempfile.gettempdir()) / "netsec_atlas_migracion.db"
    if ruta.exists():
        ruta.unlink()
    conexion = sqlite3.connect(str(ruta))
    conexion.executescript((PROJECT_ROOT / "backend" / "db" / "schema.sql").read_text(encoding="utf-8"))
    conexion.execute(
        "INSERT INTO snapshots (id, started_at, finished_at, mode, status, device_count, link_count,"
        " finding_count, note) VALUES (1, '2026-01-01T00:00:00+00:00', '2026-01-01T00:05:00+00:00',"
        " 'mock_lab', 'ok', 1, 0, 1, '')"
    )
    conexion.execute(
        "INSERT INTO devices (snapshot_id, device_id, hostname, vendor) VALUES (1, 'ACC-01', 'ACC-01', 'cisco')"
    )
    conexion.execute(
        "INSERT INTO findings (snapshot_id, finding_id, category, severity, title) VALUES"
        " (1, 'F-01-abc', 'loop', 'HIGH', 'titulo de prueba')"
    )
    conexion.commit()
    conexion.close()

    storage = Storage(str(ruta))
    try:
        assert storage.schema_version() == 1, "la migracion no se aplico"
        assert storage.get_devices(1), "se perdieron los equipos"
        assert storage.get_findings(1), "se perdieron los hallazgos"
        plan = storage._read().__enter__() if False else None
        with storage._read() as conexion:
            filas = conexion.execute(
                "EXPLAIN QUERY PLAN SELECT * FROM findings WHERE snapshot_id = ?", (1,)
            ).fetchall()
        detalle = " | ".join(str(fila[-1]) for fila in filas)
        assert "INDEX" in detalle.upper(), f"la consulta no usa indice: {detalle}"
        return f"migrada a v1 sin perder datos; plan: {detalle[:60]}"
    finally:
        storage.close()
        if ruta.exists():
            ruta.unlink()


@comprobar("T11.5", "La retencion purga en cascada y deja los N snapshots mas recientes")
def t11_5b() -> str:
    from backend.db.storage import Storage

    ruta = Path(tempfile.gettempdir()) / "netsec_atlas_retencion.db"
    if ruta.exists():
        ruta.unlink()
    storage = Storage(str(ruta))
    try:
        with storage._write() as conexion:
            for indice in range(4):
                conexion.execute(
                    "INSERT INTO snapshots (id, started_at, finished_at, mode, status, device_count,"
                    " link_count, finding_count, note) VALUES (?, '2026-01-01T00:00:00+00:00',"
                    " '2026-01-01T00:01:00+00:00', 'mock_lab', 'ok', 0, 0, 0, '')",
                    (indice + 1,),
                )
                conexion.execute(
                    "INSERT INTO findings (snapshot_id, finding_id, category, severity, title)"
                    " VALUES (?, ?, 'loop', 'HIGH', 't')",
                    (indice + 1, f"F-{indice:02d}"),
                )
        storage.purge_snapshots(keep=2)
        with storage._read() as conexion:
            snapshots = conexion.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]
            hallazgos = conexion.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        assert snapshots == 2, f"quedan {snapshots} snapshots"
        assert hallazgos == 2, f"quedan {hallazgos} hallazgos huerfanos"
        return "2 snapshots conservados y ninguna fila huerfana"
    finally:
        storage.close()
        if ruta.exists():
            ruta.unlink()


# --------------------------------------------------------------------- T11.6


@comprobar("T11.6", "La cache de NVD conserva producto y rangos y sobrevive al reinicio")
def t11_6() -> str:
    from backend.db.storage import Storage
    from backend.engine.cve_checker import CveChecker

    ruta = Path(tempfile.gettempdir()) / "netsec_atlas_cache.db"
    if ruta.exists():
        ruta.unlink()
    storage = Storage(str(ruta))
    entrada = {
        "cve_id": "CVE-2024-0001",
        "vendor": "fortinet",
        "product": "fortios",
        "cvss": 9.8,
        "affected_ranges": [{"introduced": "7.0.0", "fixed_exclusive": "7.4.3"}],
        "fixed_version": "7.4.3",
        "known_exploited": True,
        "summary": "prueba",
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-0001",
        "source": "nvd",
    }
    storage.cache_cves([entrada])
    storage.close()

    # Nuevo proceso logico: se relee la cache desde la base.
    storage2 = Storage(str(ruta))
    try:
        releida = storage2.cached_cves()
        assert releida, "la cache no sobrevive al reinicio"
        fila = releida[0]
        assert fila["product"] == "fortios", "la cache pierde el producto"
        assert fila["affected_ranges"], "la cache pierde los rangos"
        return "cache releida con producto y rangos"
    finally:
        storage2.close()
        if ruta.exists():
            ruta.unlink()


@comprobar("T11.6", "El limite de NVD se respeta: 5 peticiones por cada 30 s sin clave")
def t11_6b() -> str:
    from backend.engine.cve_checker import NvdRateLimiter

    ahora = {"t": 1000.0}
    esperas: list[float] = []

    def reloj() -> float:
        return ahora["t"]

    def dormir(segundos: float) -> None:
        esperas.append(segundos)
        ahora["t"] += segundos

    limitador = NvdRateLimiter(api_key="", clock=reloj, sleep=dormir)
    for _ in range(12):
        limitador.wait()
    assert len(esperas) >= 11, f"no se aplico la pausa minima: {esperas}"
    assert min(esperas) >= 6.0, f"la pausa minima es menor de 6 s: {min(esperas)}"
    return f"12 peticiones, {len(esperas)} pausas, minima {min(esperas):.1f} s"


# --------------------------------------------------------------------- T11.7


@comprobar("T11.7", "El verificador de la semilla funciona sin red y falla si un rango no cuadra")
def t11_7() -> str:
    script = PROJECT_ROOT / "scripts" / "verify_cve_seed.py"
    limpio = subprocess.run(
        [sys.executable, str(script), "--offline"], capture_output=True, text=True
    )
    assert limpio.returncode == 0, f"la verificacion offline falla: {limpio.stdout}{limpio.stderr}"

    semilla = Path(tempfile.gettempdir()) / "netsec_atlas_semilla_manipulada.json"
    datos = json.loads((PROJECT_ROOT / "data" / "cve_seed.json").read_text(encoding="utf-8"))
    for entrada in datos["entries"]:
        if entrada["affected_ranges"]:
            entrada["affected_ranges"].append({"introduced": "99.0", "fixed_exclusive": "99.1"})
            break
    semilla.write_text(json.dumps(datos, ensure_ascii=False), encoding="utf-8")
    try:
        manipulado = subprocess.run(
            [sys.executable, str(script), "--offline", "--seed", str(semilla)],
            capture_output=True,
            text=True,
        )
        assert manipulado.returncode != 0, "un rango manipulado deberia hacer fallar la verificacion"
        return "offline en verde y fallo detectado con un rango manipulado"
    finally:
        if semilla.exists():
            semilla.unlink()


# --------------------------------------------------------------------- T11.8


@comprobar("T11.8", "La tabla de tiempos esta versionada en el repositorio")
def t11_8() -> str:
    ruta = PROJECT_ROOT / "BENCHMARKS.md"
    assert ruta.exists(), "falta BENCHMARKS.md"
    texto = ruta.read_text(encoding="utf-8")
    assert "ms/equipo" in texto and "ms/comando" in texto, "la tabla no tiene las columnas esperadas"
    lineas = [linea for linea in texto.splitlines() if linea.startswith("| simulado")]
    assert lineas, "la tabla no tiene mediciones"
    return f"{len(lineas)} escenarios medidos en BENCHMARKS.md"


# --------------------------------------------------------------------- T11.9


@comprobar("T11.9", "Tras reiniciar, /api/topology responde 200 sin volver a escanear")
def t11_9() -> str:
    from fastapi.testclient import TestClient

    from backend.api.deps import get_state
    from backend.api.main import create_app
    from backend.core.config import get_settings

    settings = get_settings()
    ruta = Path(tempfile.gettempdir()) / "netsec_atlas_arranque.db"
    if ruta.exists():
        ruta.unlink()
    object.__setattr__(settings, "db_path", str(ruta))
    try:
        get_state().reset()
        with TestClient(create_app()) as cliente:
            cliente.post("/api/scan", json={"mode": "mock_lab", "force": True})
            antes = len(get_state().storage.list_snapshots(limit=100))
            nodos = len(get_state().graph.nodes)

        get_state().reset()
        with TestClient(create_app()) as cliente:
            respuesta = cliente.get("/api/topology")
            despues = len(get_state().storage.list_snapshots(limit=100))
            origen = get_state().data_source
        assert respuesta.status_code == 200, f"/api/topology devolvio {respuesta.status_code}"
        assert despues == antes, "el arranque creo un snapshot nuevo"
        assert origen == "restaurado", f"el arranque no restored: {origen}"
        assert len(respuesta.json()["nodes"]) == nodos, "el grafo restaurado no coincide"
        return f"200 con {nodos} nodos restaurados, sin escaneo (data_source={origen})"
    finally:
        get_state().reset()
        if ruta.exists():
            ruta.unlink()


def main() -> int:
    for funcion in (
        t11_1,
        t11_2,
        t11_2b,
        t11_3,
        t11_4,
        t11_5,
        t11_5b,
        t11_6,
        t11_6b,
        t11_7,
        t11_8,
        t11_9,
    ):
        funcion()

    print("| Tarea | Criterio | Resultado | Detalle |")
    print("|---|---|---|---|")
    fallos = 0
    for tarea, criterio, ok, detalle in RESULTADOS:
        if not ok:
            fallos += 1
        marca = "OK" if ok else "FALLO"
        print(f"| {tarea} | {criterio} | {marca} | {detalle[:110]} |")
    print()
    if fallos:
        print(f"{fallos} criterios sin cumplir")
        return 1
    print(f"Todos los criterios de la Fase 11 se cumplen ({len(RESULTADOS)} comprobaciones)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())