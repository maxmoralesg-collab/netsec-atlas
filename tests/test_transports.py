"""Pruebas de los tres transportes contra los dispositivos (T11.3).

Ninguna prueba toca la red ni el hardware: los transportes reciben dobles
propios. Lo que se comprueba aqui es la garantia que importa en un despliegue
real: de un dispositivo sale solo lectura, una sola sesion por equipo y los
tiempos de espera se respetan.
"""

from __future__ import annotations

import httpx
import pytest

from backend.core.safety import SafetyError
from backend.drivers.transports.netconf import (
    NetconfHostKeyError,
    SafeNetconfSession,
    host_en_known_hosts,
)
from backend.drivers.transports.rest import SafeHttpClient
from backend.drivers.transports.ssh import SafeSshSession

BASE_URL = "https://equipo.example/api/"


# --------------------------------------------------------------------- REST


def _cliente(handler, **kwargs) -> SafeHttpClient:
    return SafeHttpClient(base_url=BASE_URL, transport=httpx.MockTransport(handler), **kwargs)


def test_un_get_devuelve_el_cuerpo_parseado():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        return httpx.Response(200, json={"status": "ok"})

    with _cliente(handler) as cliente:
        assert cliente.get("system/status") == {"status": "ok"}


def test_la_cabecera_authorization_solo_va_con_token():
    vistas: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        vistas.append(request)
        return httpx.Response(200, json={})

    with _cliente(handler, token="secreto") as cliente:
        cliente.get("system/status")
    assert vistas[0].headers["Authorization"] == "Bearer secreto"

    with _cliente(handler) as cliente:
        cliente.get("system/status")
    assert "Authorization" not in vistas[1].headers


@pytest.mark.parametrize("metodo", ["post", "put", "delete", "patch"])
def test_los_verbos_de_escritura_no_salen_nunca(metodo):
    llamadas: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        llamadas.append(request)
        return httpx.Response(200, json={})

    with _cliente(handler) as cliente:
        with pytest.raises(SafetyError):
            if metodo == "delete":
                cliente.delete("system/config")
            else:
                getattr(cliente, metodo)("system/config", {"a": 1})
    assert llamadas == [], "un verbo de escritura no puede generar ninguna peticion"


def test_una_url_de_otro_host_se_rechaza():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={})

    with _cliente(handler) as cliente:
        with pytest.raises(SafetyError):
            cliente.get("http://otro.example/secreto")


def test_un_error_de_red_se_reintenta_y_un_error_del_equipo_no():
    intentos = {"red": 0, "http": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        intentos["red"] += 1
        raise httpx.ConnectError("sin ruta", request=request)

    with _cliente(handler, max_retries=2) as cliente:
        with pytest.raises(SafetyError):
            cliente.get("system/status")
    assert intentos["red"] == 3, "un fallo de red se reintenta hasta el limite"

    def handler_500(request: httpx.Request) -> httpx.Response:
        intentos["http"] += 1
        return httpx.Response(500, text="error del equipo")

    with _cliente(handler_500, max_retries=2) as cliente:
        with pytest.raises(SafetyError):
            cliente.get("system/status")
    assert intentos["http"] == 1, "un error del equipo no se reintenta"


def test_el_tiempo_de_espera_proviene_de_la_configuracion():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={})

    with _cliente(handler, timeout=7.5) as cliente:
        assert cliente.timeout == 7.5
        cliente.get("system/status")


def test_la_conexion_se_reutiliza_entre_lecturas():
    clientes: list[int] = []

    def factory() -> httpx.Client:
        clientes.append(1)
        return httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={})))

    cliente = SafeHttpClient(base_url=BASE_URL, client_factory=factory)
    with cliente:
        cliente.get("a")
        cliente.get("b")
    assert len(clientes) == 1


# ---------------------------------------------------------------------- SSH


class ConexionFalsa:
    def __init__(self) -> None:
        self.comandos: list[str] = []
        self.cerrada = False

    def send_command(self, command: str) -> str:
        self.comandos.append(command)
        return f"salida de {command}"

    def disconnect(self) -> None:
        self.cerrada = True


def test_un_comando_de_escritura_se_rechaza_antes_del_handshake():
    conexiones: list[object] = []

    def connector(**kwargs):
        conexiones.append(kwargs)
        return ConexionFalsa()

    with SafeSshSession(host="equipo.example", vendor="cisco", connector=connector) as sesion:
        with pytest.raises(SafetyError):
            sesion.run("configure terminal")
    assert conexiones == [], "un comando de escritura no puede abrir la conexion"


def test_la_sesion_se_abre_una_vez_y_se_reutiliza():
    conexiones: list[object] = []

    def connector(**kwargs):
        conexiones.append(kwargs)
        return ConexionFalsa()

    with SafeSshSession(host="equipo.example", vendor="cisco", connector=connector) as sesion:
        assert sesion.run("show version") == "salida de show version"
        assert sesion.run("show interfaces") == "salida de show interfaces"
        assert sesion.is_open
    assert len(conexiones) == 1, "una sesion por equipo, no una por comando"


def test_el_tiempo_de_espera_y_los_reintentos_vienen_de_la_configuracion():
    seen: list[dict] = []

    def connector(**kwargs):
        seen.append(kwargs)
        return ConexionFalsa()

    with SafeSshSession(
        host="equipo.example", vendor="cisco", connector=connector, timeout=9, max_retries=1
    ) as sesion:
        sesion.run("show version")
    assert seen[0]["conn_timeout"] == 9


def test_un_fallo_de_red_se_reintenta_y_uno_de_autenticacion_no(monkeypatch):
    monkeypatch.setattr("backend.drivers.transports.ssh._dormir", lambda _s: None)
    intentos = {"red": 0}

    def connector_red(**kwargs):
        intentos["red"] += 1
        raise TimeoutError("sin ruta")

    sesion = SafeSshSession(
        host="equipo.example", vendor="cisco", connector=connector_red, max_retries=2
    )
    with pytest.raises(RuntimeError):
        sesion.run("show version")
    assert intentos["red"] == 3

    intentos_auth = {"n": 0}

    def connector_auth(**kwargs):
        intentos_auth["n"] += 1
        raise ValueError("credenciales invalidas")

    sesion = SafeSshSession(
        host="equipo.example", vendor="cisco", connector=connector_auth, max_retries=2
    )
    with pytest.raises(RuntimeError):
        sesion.run("show version")
    assert intentos_auth["n"] == 1, "un fallo de autenticacion no se reintenta"


def test_cerrar_la_sesion_es_idempotente():
    conexion = ConexionFalsa()

    def connector(**kwargs):
        return conexion

    sesion = SafeSshSession(host="equipo.example", vendor="cisco", connector=connector)
    sesion.run("show version")
    sesion.close()
    sesion.close()
    assert conexion.cerrada


# ------------------------------------------------------------------ NETCONF


@pytest.fixture()
def known_hosts(tmp_path, monkeypatch):
    ruta = tmp_path / "known_hosts"
    ruta.write_text("equipo.example ssh-rsa AAAA\n", encoding="utf-8")
    monkeypatch.setenv("NETSEC_KNOWN_HOSTS", str(ruta))
    return ruta


class DispositivoFalso:
    def __init__(self) -> None:
        self.server_capabilities = {"ietf-netconf": "1.0"}
        self.llamadas: list[tuple] = []
        self._session = SesionFalsa()

    def get(self):
        self.llamadas.append(("get", None))
        return "<datos/>"

    def get_config(self, source="running", filter=None):
        self.llamadas.append(("get-config", source, filter))
        return "<config/>"


class SesionFalsa:
    def __init__(self) -> None:
        self.cerrada = False

    def close(self) -> None:
        self.cerrada = True


def test_un_host_desconocido_se_rechaza_antes_del_handshake(known_hosts):
    conexiones: list[object] = []

    def connector(**kwargs):
        conexiones.append(kwargs)
        return DispositivoFalso()

    sesion = SafeNetconfSession(host="otro.example", port=830, connector=connector)
    with pytest.raises(NetconfHostKeyError):
        sesion.get()
    assert conexiones == []


def test_sin_known_hosts_no_se_intenta_conectar(tmp_path, monkeypatch):
    monkeypatch.setenv("NETSEC_KNOWN_HOSTS", str(tmp_path / "no-existe"))
    conexiones: list[object] = []

    def connector(**kwargs):
        conexiones.append(kwargs)
        return DispositivoFalso()

    sesion = SafeNetconfSession(host="equipo.example", port=830, connector=connector)
    with pytest.raises(NetconfHostKeyError):
        sesion.get()
    assert conexiones == []


def test_un_host_declarado_conecta_con_verificacion_de_huella(known_hosts):
    dispositivos: list[DispositivoFalso] = []

    def connector(**kwargs):
        dispositivos.append(DispositivoFalso())
        return dispositivos[-1]

    with SafeNetconfSession(host="equipo.example", port=830, connector=connector) as sesion:
        assert sesion.get() == "<datos/>"
        assert sesion.get_capabilities() == {"ietf-netconf": "1.0"}
    assert dispositivos, "la sesion debe abrirse con el host declarado"


def test_solo_se_admiten_lecturas_netc_conf(known_hosts):
    sesion = SafeNetconfSession(host="equipo.example", port=830, connector=lambda **k: DispositivoFalso())
    with pytest.raises(SafetyError):
        sesion.get_config(source="candidate")


def test_el_filtro_se_normaliza_a_subtree_o_xpath(known_hosts):
    dispositivo = DispositivoFalso()

    def connector(**kwargs):
        return dispositivo

    with SafeNetconfSession(host="equipo.example", port=830, connector=connector) as sesion:
        sesion.get_config(filter="<interfaces/>")
        sesion.get_config(filter="/network")
    assert dispositivo.llamadas[0] == ("get-config", "running", ("subtree", "<interfaces/>"))
    assert dispositivo.llamadas[1] == ("get-config", "running", ("xpath", "/network"))


def test_la_lectura_de_known_hosts_detecta_los_hosts_declarados(known_hosts):
    hosts, con_hash = __import__(
        "backend.drivers.transports.netconf", fromlist=["read_known_hosts"]
    ).read_known_hosts(known_hosts)
    assert "equipo.example" in hosts
    assert con_hash is False
    assert host_en_known_hosts("equipo.example", 830, known_hosts) is True
    assert host_en_known_hosts("otro.example", 830, known_hosts) is False