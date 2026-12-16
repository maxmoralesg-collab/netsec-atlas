"""Comparacion de versiones aware por familia de plataforma."""

from __future__ import annotations

import re
from typing import Iterable

_NUM = re.compile(r"\d+")


def parse_version(version: str) -> tuple[int, ...]:
    """Extrae los componentes numericos de una version como tupla de enteros."""
    if not version:
        return (0,)
    parts = _NUM.findall(version)
    if not parts:
        return (0,)
    return tuple(int(p) for p in parts)


def _pad(a: tuple[int, ...], b: tuple[int, ...]) -> tuple[tuple[int, ...], tuple[int, ...]]:
    size = max(len(a), len(b))
    return a + (0,) * (size - len(a)), b + (0,) * (size - len(b))


def compare_versions(left: str, right: str, family: str = "semver") -> int:
    """Compara dos versiones. Devuelve -1, 0 o 1.

    Para VRP (Huawei) y IOS-XE el formato sigue siendo numerico por componentes, por
    lo que la comparacion semver sirve tambien para los trains (17.6.3 contra 17.12.4).
    """
    if family == "vrp":
        return _compare_vrp(left, right)
    l, r = _pad(parse_version(left), parse_version(right))
    if l < r:
        return -1
    if l > r:
        return 1
    return 0


def _compare_vrp(left: str, right: str) -> int:
    """VRP usa VxxxRxxxCxx; si no se puede normalizar se cae a la comparacion numerica."""
    def vrp_key(value: str) -> tuple[int, ...] | None:
        m = re.search(r"v?(\d{3})r(\d{3})c(\d{2})", value or "", re.IGNORECASE)
        if not m:
            return None
        return (int(m.group(1)), int(m.group(2)), int(m.group(3)))

    lk, rk = vrp_key(left), vrp_key(right)
    if lk and rk:
        return (lk > rk) - (lk < rk)
    return compare_versions(left, right, "semver")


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
