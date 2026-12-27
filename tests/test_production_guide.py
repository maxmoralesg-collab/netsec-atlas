"""La guia de puesta en produccion no contradice la politica de solo lectura.

La guia de produccion (README, seccion "Guia de puesta en produccion") declara,
para cada familia de fabricante, el usuario de solo lectura con el que se conecta
NetSec Atlas y los comandos que el motor ejecutara contra el equipo. Ese contrato
vive en data/production_profiles.yaml.

Este test recorre el fichero y comprueba, familia por familia y comando por
comando, que:

- cada comando declarado pasa check_cli(vendor, comando) en su familia,
- la lista de comandos es exactamente la que declara el driver (no inventada),
- las familias del fichero son las que el motor soporta,
- cada familia declara transporte, usuario, privilegio, comandos y pasos de
  preparacion,
- un comando de escritura sigue rechazado: la politica no se ha ablandado,
- los pasos de preparacion (los que aplica un tecnico) NO se confunden con los
  comandos que ejecuta el motor,
- la guia del README reproduce el fichero sin separarse de el.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from backend.core.safety import (
    ALLOWED_PREFIXES,
    SUPPORTED_METHODS,
    SafetyError,
    check_cli,
    check_http,
)
from backend.drivers.registry import DRIVER_CLASSES, get_driver

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PROFILES_PATH = PROJECT_ROOT / "data" / "production_profiles.yaml"
README_PATH = PROJECT_ROOT / "README.md"

GUIDE_TITLE = "## 12. Guia de puesta en produccion"

# El fichero de perfiles se lee al importar el modulo: pytest necesita los ids
# para parametrizar los casos.
PERFILES = yaml.safe_load(PROFILES_PATH.read_text(encoding="utf-8"))
FAMILIES: dict[str, dict] = PERFILES["families"]
EXCLUDED: dict[str, str] = PERFILES.get("excluded_families") or {}

# Comandos de escritura: tienen que seguir siendo rechazados aunque la guia los
# mencione. Uno por familia, con el verbo tipico de cada plataforma.
WRITE_COMMANDS: dict[str, tuple[str, ...]] = {
    "cisco": ("conf t", "configure terminal", "write memory", "reload"),
    "fortinet": ("config system interface", "set system global hostname x"),
    "huawei": ("system-view", "save", "commit"),
    "aruba": ("configure terminal", "vlan 100"),
    "mikrotik": ("/system/user/add name=x", "/ip/firewall/filter/add chain=input action=accept"),
}

BASE_URL = "https://equipo.inventario.local"


def _casos_comando() -> list[tuple[str, str]]:
    """Un caso por familia y comando: (familia, comando)."""
    return [
        (familia, comando)
        for familia, perfil in FAMILIES.items()
        for comando in perfil["commands"]
    ]


def _guia() -> str:
    """Texto de la seccion de la guia dentro del README."""
    contenido = README_PATH.read_text(encoding="utf-8")
    inicio = contenido.find(GUIDE_TITLE)
    assert inicio >= 0, f"El README no tiene la seccion {GUIDE_TITLE!r}"
    return contenido[inicio:]


# ---------------------------------------------------------------------------
# El fichero de perfiles
# ---------------------------------------------------------------------------
def test_perfiles_es_un_fichero_yaml_valido():
    assert isinstance(PERFILES, dict)
    assert PERFILES.get("version") == 1
    assert FAMILIES, "El fichero de perfiles no declara ninguna familia"


def test_familias_del_fichero_son_familias_del_motor():
    """Las familias del YAML coinciden con las que el motor soporta.

    La allowlist real se importa del motor: no se duplica aqui. Las familias que
    el motor conoce pero quedan fuera de la guia (paloalto: punto de extension
    sin transporte) tienen que estar declaradas como excluidas y con motivo.
    """
    del_motor = set(ALLOWED_PREFIXES) & set(DRIVER_CLASSES)
    declaradas = set(FAMILIES) | set(EXCLUDED)
    assert declaradas == del_motor, (
        "Las familias declaradas en production_profiles.yaml no coinciden con las "
        f"que soporta el motor: declaradas={sorted(declaradas)} motor={sorted(del_motor)}"
    )
    for familia, motivo in EXCLUDED.items():
        assert familia in del_motor
        assert motivo.strip(), f"La familia excluida {familia} debe explicar el motivo"


@pytest.mark.parametrize("familia", sorted(FAMILIES))
def test_cada_familia_declara_el_contrato_completo(familia: str):
    """Cada familia declara vendor, transporte, usuario, privilegio y comandos."""
    perfil = FAMILIES[familia]
    for campo in ("vendor", "transport", "read_only_user", "privilege", "commands", "setup"):
        assert campo in perfil, f"La familia {familia} no declara {campo}"

    assert perfil["vendor"] == familia
    assert perfil["vendor"] in ALLOWED_PREFIXES
    assert perfil["transport"] in SUPPORTED_METHODS

    driver = get_driver(perfil["vendor"])
    assert perfil["transport"] in driver.supported_methods, (
        f"El driver de {familia} no admite el transporte {perfil['transport']}"
    )

    assert str(perfil["read_only_user"]).strip()
    assert str(perfil["privilege"]).strip()
    assert isinstance(perfil["commands"], list) and perfil["commands"]
    assert isinstance(perfil["setup"], list) and perfil["setup"]


# ---------------------------------------------------------------------------
# La guia no contradice la politica de solo lectura
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("familia,comando", _casos_comando(), ids=lambda v: str(v))
def test_comando_de_la_guia_pasa_check_cli(familia: str, comando: str):
    """Cada comando que NetSec Atlas ejecutara pasa check_cli en su familia."""
    vendor = FAMILIES[familia]["vendor"]
    assert check_cli(vendor, comando) == comando


@pytest.mark.parametrize("familia", sorted(FAMILIES))
def test_los_comandos_son_los_del_driver(familia: str):
    """La lista de comandos es la del driver: ni uno mas, ni uno menos."""
    driver = get_driver(FAMILIES[familia]["vendor"])
    declarados = list(FAMILIES[familia]["commands"])
    assert declarados == list(driver.cli_commands)


@pytest.mark.parametrize("familia", sorted(FAMILIES))
def test_los_endpoints_rest_pasan_check_http(familia: str):
    """Las lecturas REST que hace el motor tambien son de solo lectura."""
    for ruta in FAMILIES[familia].get("api_endpoints") or []:
        url = f"{BASE_URL}/{ruta.lstrip('/')}"
        assert check_http("GET", url, f"{BASE_URL}/") == url


@pytest.mark.parametrize("familia", sorted(FAMILIES))
def test_un_comando_de_escritura_sigue_rechazado(familia: str):
    """Caso negativo explicito: la politica sigue siendo de solo lectura."""
    vendor = FAMILIES[familia]["vendor"]
    for comando in WRITE_COMMANDS[familia]:
        with pytest.raises(SafetyError):
            check_cli(vendor, comando)


# ---------------------------------------------------------------------------
# Los dos tipos de comando no se confunden
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("familia", sorted(FAMILIES))
def test_los_pasos_de_preparacion_no_son_comandos_del_motor(familia: str):
    """Los pasos de preparacion los aplica una persona: no los envia el motor.

    check_cli solo valida lo que el motor va a enviar. Un paso de "setup" que
    pasara el filtro seria indistinguible de un comando del motor, y el motor
    nunca debe ejecutar un paso de preparacion.
    """
    perfil = FAMILIES[familia]
    comandos = set(perfil["commands"])
    vendor = perfil["vendor"]
    rechazados = [
        paso
        for paso in perfil["setup"]
        if _rechazado(vendor, paso)
    ]
    assert rechazados, (
        f"La familia {familia} no tiene ningun paso de preparacion rechazado por check_cli: "
        "la guia no distingue los dos tipos de comando"
    )
    for paso in perfil["setup"]:
        assert paso not in comandos, f"El paso {paso!r} esta repetido como comando del motor"


def _rechazado(vendor: str, paso: str) -> bool:
    try:
        check_cli(vendor, paso)
    except SafetyError:
        return True
    return False


# ---------------------------------------------------------------------------
# La guia del README reproduce el fichero
# ---------------------------------------------------------------------------
def test_la_guia_existe_en_el_readme():
    contenido = README_PATH.read_text(encoding="utf-8")
    assert GUIDE_TITLE in contenido
    guia = _guia()
    for familia in FAMILIES:
        assert familia.lower() in guia.lower(), f"La guia no menciona la familia {familia}"
    for clave in ("piloto", "Ventana de cambio", "rollback"):
        assert clave.lower() in guia.lower(), f"La guia no menciona {clave!r}"


@pytest.mark.parametrize("familia", sorted(FAMILIES))
def test_la_guia_reproduce_los_comandos_del_fichero(familia: str):
    """Los comandos que la guia dice que ejecutara el motor son los del fichero."""
    guia = _guia()
    for comando in FAMILIES[familia]["commands"]:
        assert comando in guia, f"La guia no reproduce el comando {comando!r} de {familia}"


@pytest.mark.parametrize("familia", sorted(FAMILIES))
def test_la_guia_reproduce_los_pasos_de_preparacion(familia: str):
    """Los pasos que aplica el tecnico tambien salen del fichero, sin duplicarlos."""
    guia = _guia()
    for paso in FAMILIES[familia]["setup"]:
        assert paso in guia, f"La guia no reproduce el paso {paso!r} de {familia}"
