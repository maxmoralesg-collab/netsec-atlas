"""Pruebas del escaneo concurrente y del despacho por metodo de transporte."""

from __future__ import annotations

import time

from backend.drivers.base import DeviceSpec
from backend.drivers.registry import DRIVER_CLASSES
from backend.engine.scanner import Scanner
from backend.models.schemas import Device, DeviceSnapshot


class StorageFalso:
    """Doble de almacenamiento: solo devuelve el identificador del snapshot."""

    def __init__(self) -> None:
        self.guardados = 0

    def save_snapshot(self, *args, **kwargs) -> int:
        self.guardados += 1
        return 1


def _spec(device_id: str, method: str = "ssh", port: int = 22) -> DeviceSpec:
    """Equipo de prueba con el metodo de transporte declarado."""
    return DeviceSpec(
        id=device_id,
        vendor="cisco",
        host="127.0.0.1",
        port=port,
        method=method,
        role="access_switch",
        mgmt_ip="127.0.0.1",
        site="TEST",
        mode="real",
    )


def _driver_falso(delay: float = 0.2, supported=("ssh", "restapi", "netconf"), fallo_en=()):
    """Driver de doble con registro propio de llamadas, comandos y metodos.

    Cada comando de solo lectura se anota, igual que en un driver real, para
    poder comprobar que el recorrido concurrente ejecuta exactamente los
    mismos comandos por equipo que el recorrido en serie.
    """
    registro: dict = {"collect": [], "comandos": {}, "metodos": []}

    class DriverFalso:
        vendor = "cisco"
        supported_methods = supported

        def collect(self, spec):
            registro["collect"].append(spec.id)
            registro["metodos"].append(spec.method)
            registro["comandos"].setdefault(spec.id, []).extend(
                ["version", "config", "neighbors"]
            )
            if spec.id in fallo_en:
                raise RuntimeError(f"fallo simulado en {spec.id}")
            time.sleep(delay)
            return DeviceSnapshot(
                device=Device(
                    id=spec.id,
                    hostname=spec.id,
                    vendor=spec.vendor,
                    model=spec.model,
                    role=spec.role,
                    mgmt_ip=spec.mgmt_ip,
                    site=spec.site,
                    source_mode=spec.mode,
                )
            )

    return DriverFalso, registro


def test_el_escaneo_concurrente_es_mas_rapido_que_el_serie(monkeypatch):
    """Ocho equipos con 0,2 s cada uno: con concurrencia 4 se gana la mitad."""
    driver, registro = _driver_falso(delay=0.2)
    monkeypatch.setitem(DRIVER_CLASSES, "cisco", driver)
    specs = [_spec(f"EQ-{indice:02d}") for indice in range(8)]

    serie = Scanner(storage=StorageFalso(), concurrency=1)
    inicio = time.perf_counter()
    snaps_serie, errores_serie = serie._collect(specs)
    t_serie = time.perf_counter() - inicio
    llamadas_serie = list(registro["collect"])
    comandos_serie = {clave: list(valores) for clave, valores in registro["comandos"].items()}

    registro["collect"].clear()
    registro["comandos"].clear()

    concurrente = Scanner(storage=StorageFalso(), concurrency=4)
    inicio = time.perf_counter()
    snaps_conc, errores_conc = concurrente._collect(specs)
    t_conc = time.perf_counter() - inicio
    llamadas_conc = list(registro["collect"])
    comandos_conc = {clave: list(valores) for clave, valores in registro["comandos"].items()}

    assert len(llamadas_serie) == 8
    # El driver se llama el MISMO numero de veces en los dos recorridos.
    assert len(llamadas_conc) == len(llamadas_serie)
    # Y los comandos por equipo son exactamente los mismos.
    assert comandos_conc == comandos_serie
    assert t_conc < t_serie / 2
    assert [snap.device.id for snap in snaps_conc] == [snap.device.id for snap in snaps_serie]
    assert errores_conc == errores_serie


def test_un_equipo_que_falla_no_tumba_el_escaneo(monkeypatch):
    driver, _registro = _driver_falso(delay=0.0, fallo_en={"EQ-03"})
    monkeypatch.setitem(DRIVER_CLASSES, "cisco", driver)
    specs = [_spec(f"EQ-{indice:02d}") for indice in range(5)]

    snaps, errores = Scanner(storage=StorageFalso(), concurrency=4)._collect(specs)

    estados = {snap.device.id: snap.device.status for snap in snaps}
    assert estados["EQ-03"] == "error"
    assert estados["EQ-00"] == "ok"
    assert [error["device_id"] for error in errores] == ["EQ-03"]


def test_un_metodo_no_soportado_deja_el_equipo_en_error(monkeypatch):
    """El scanner usado directamente no revienta: el equipo queda en error."""
    driver, registro = _driver_falso(delay=0.0)
    monkeypatch.setitem(DRIVER_CLASSES, "cisco", driver)

    snaps, errores = Scanner(storage=StorageFalso(), concurrency=4)._collect(
        [_spec("EQ-TELNET", method="telnet")]
    )

    assert registro["collect"] == []
    assert snaps[0].device.status == "error"
    assert snaps[0].device.error_kind == "unsupported_method"
    assert errores[0]["kind"] == "unsupported_method"
    assert "telnet" in errores[0]["error"]


def test_con_restapi_no_se_abre_una_sesion_ssh(monkeypatch):
    """Un puerto de API nunca recibe una sesion SSH."""
    intentos: list = []

    class SesionSshProhibida:
        def __init__(self, *args, **kwargs):
            intentos.append(args)
            raise RuntimeError("Error SSH en 127.0.0.1: no se debe abrir SSH")

    monkeypatch.setattr("backend.drivers.transports.ssh.SafeSshSession", SesionSshProhibida)

    snaps, errores = Scanner(storage=StorageFalso(), concurrency=4)._collect(
        [_spec("EQ-API", method="restapi", port=443)]
    )

    assert intentos == []
    assert all("Error SSH" not in str(error.get("error", "")) for error in errores)
    assert snaps[0].device.status == "error"


def test_el_metodo_declarado_llega_al_driver(monkeypatch):
    driver, registro = _driver_falso(delay=0.0)
    monkeypatch.setitem(DRIVER_CLASSES, "cisco", driver)

    Scanner(storage=StorageFalso(), concurrency=4)._collect(
        [_spec("EQ-API", method="restapi", port=443)]
    )

    assert registro["metodos"] == ["restapi"]
