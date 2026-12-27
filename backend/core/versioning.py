"""Comparacion de versiones aware por familia de plataforma.

Dos correcciones sobre el comportamiento heredado:

- **Sufijo de train**: la letra final ("12.4.15a") es un componente de orden
  superior respecto a la version sin letra ("12.4.15" < "12.4.15a"). Asi un
  equipo en 16.12.10 sigue siendo ANTERIOR al train corregido 16.12.10a y, por
  tanto, sigue dentro del rango vulnerable cuyo `fixed_exclusive` es 16.12.10a.
- **VRP (Huawei)**: el numero V no es un ordinal. El train V800 es anterior al
  train V200 de la serie S (el recomendado en el dominio), de modo que un equipo
  con V800R018C00 queda por debajo de V200R021C00SP1 y se alerta. El orden de
  plataformas lo fija `VRP_PLATFORM_ORDER` y, dentro de la misma plataforma,
  manda el desglose RxxxCxx (release, patch y service pack).
"""

from __future__ import annotations

import re
from collections.abc import Iterable

_NUM = re.compile(r"\d+")
_TOKEN = re.compile(r"\d+|[A-Za-z]+")
_VRP = re.compile(r"v?(\d{3})r(\d{3})c(\d{2})", re.IGNORECASE)
_VRP_SP = re.compile(r"sp[a-z]?(\d+)", re.IGNORECASE)
_VRP_PLAIN = re.compile(r"(?<![\w.])(\d{1,3})\.(\d{1,4})(?![\w.])")

# Orden de las plataformas VRP. El numero V no es un ordinal: V800 es un train
# anterior al train V200 de la serie S, que es el recomendado. Las plataformas
# desconocidas se ordenan al final y entre si por su numero.
VRP_PLATFORM_ORDER: dict[int, int] = {
    100: 0,  # train inicial
    800: 1,  # train anterior al de la serie S
    200: 2,  # train de la serie S (el recomendado en el dominio)
    300: 3,
    400: 4,
    500: 5,
    600: 6,
    700: 7,
    900: 8,
}


def parse_version(version: str) -> tuple[int, ...]:
    """Extrae los componentes numericos de una version como tupla de enteros."""
    if not version:
        return (0,)
    parts = _NUM.findall(version)
    if not parts:
        return (0,)
    return tuple(int(p) for p in parts)


def _tokens(version: str) -> list[tuple[int, int, str]]:
    """Tokeniza una version: numeros como (1, n, "") y letras como (0, 0, letra).

    La marca distingue el tipo: ante el mismo hueco, una letra ordena antes que
    un numero ("15.2(4)S7" frente a "15.2(4).1"), igual que antes.
    """
    tokens: list[tuple[int, int, str]] = []
    for match in _TOKEN.finditer(version or ""):
        texto = match.group(0)
        if texto.isdigit():
            tokens.append((1, int(texto), ""))
        else:
            tokens.append((0, 0, texto.lower()))
    return tokens


def _compare_tokens(left: list[tuple[int, int, str]], right: list[tuple[int, int, str]]) -> int:
    """Compara dos listas de tokens. Devuelve -1, 0 o 1."""
    for a, b in zip(left, right, strict=False):
        if a == b:
            continue
        if a[0] != b[0]:
            return -1 if a[0] < b[0] else 1
        if a[0] == 1:
            return -1 if a[1] < b[1] else 1
        return -1 if a[2] < b[2] else 1
    if len(left) == len(right):
        return 0
    # La version mas corta es anterior, salvo que la larga solo anada ceros
    # (16.12 y 16.12.0 siguen siendo la misma version).
    extra = left[len(right):] if len(left) > len(right) else right[len(left):]
    if extra and all(token[0] == 1 and token[1] == 0 for token in extra):
        return 0
    return -1 if len(left) < len(right) else 1


def compare_versions(left: str, right: str, family: str = "semver") -> int:
    """Compara dos versiones. Devuelve -1, 0 o 1.

    Para VRP (Huawei) manda el desglose RxxxCxx y el orden de plataformas; para
    el resto la comparacion es numerica con el sufijo de train como componente
    de orden superior ("12.4.15" < "12.4.15a").
    """
    if family == "vrp":
        return _compare_vrp(left, right)
    return _compare_tokens(_tokens(left), _tokens(right))


def _compare_vrp(left: str, right: str) -> int:
    """VRP usa VxxxRxxxCxx; si no se puede normalizar se cae a la comparacion general."""
    lk, rk = _vrp_key(left), _vrp_key(right)
    if lk and rk:
        return (lk > rk) - (lk < rk)
    return _compare_tokens(_tokens(left), _tokens(right))


def _vrp_key(value: str) -> tuple[int, int, int, int] | None:
    """Clave de orden de una version VRP: (plataforma, release, patch, service pack).

    Acepta el formato completo (V800R018C00, V200R021C00SP1) y el abreviado
    que reportan algunos equipos ("8.180" es el equivalente de V800R018C00).
    """
    texto = value or ""
    match = _VRP.search(texto)
    if match:
        plataforma = int(match.group(1))
        release = int(match.group(2))
        patch = int(match.group(3))
    else:
        match = _VRP_PLAIN.search(texto)
        if not match:
            return None
        plataforma = int(match.group(1)) * 100
        release = int(match.group(2)) // 10
        patch = int(match.group(2)) % 10
    sp = _VRP_SP.search(texto)
    service_pack = int(sp.group(1)) if sp else 0
    rango = VRP_PLATFORM_ORDER.get(plataforma)
    if rango is None:
        rango = len(VRP_PLATFORM_ORDER) + plataforma
    return (rango, release, patch, service_pack)


def version_in_ranges(
    version: str,
    ranges: Iterable[dict],
    family: str = "semver",
) -> bool:
    """Indica si la version cae dentro de alguno de los rangos afectados.

    Cada rango acepta: introduced (opcional), fixed_exclusive (opcional),
    fixed_inclusive (opcional) y fixed_version (informativo, no se usa para el match).
    """
    for entry in ranges or ():
        exact = entry.get("exact")
        if exact is not None:
            if compare_versions(version, exact, family) == 0:
                return True
            continue
        introduced = entry.get("introduced")
        if introduced and compare_versions(version, introduced, family) < 0:
            continue
        fixed_exclusive = entry.get("fixed_exclusive")
        fixed_inclusive = entry.get("fixed_inclusive")
        if fixed_exclusive and compare_versions(version, fixed_exclusive, family) >= 0:
            continue
        if fixed_inclusive and compare_versions(version, fixed_inclusive, family) > 0:
            continue
        return True
    return False


def version_below(version: str, recommended: str, family: str = "semver") -> bool:
    """True cuando la version instalada es anterior a la recomendada."""
    return compare_versions(version, recommended, family) < 0
