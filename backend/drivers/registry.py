"""Registro de drivers por fabricante."""

from __future__ import annotations

from .aruba import ArubaDriver
from .base import BaseDeviceDriver
from .cisco import CiscoDriver
from .fortinet import FortinetDriver
from .huawei import HuaweiDriver
from .linux import LinuxDriver
from .mikrotik import MikroTikDriver
from .paloalto import PaloAltoDriver

DRIVER_CLASSES: dict[str, type[BaseDeviceDriver]] = {
    CiscoDriver.vendor: CiscoDriver,
    FortinetDriver.vendor: FortinetDriver,
    HuaweiDriver.vendor: HuaweiDriver,
    ArubaDriver.vendor: ArubaDriver,
    MikroTikDriver.vendor: MikroTikDriver,
    PaloAltoDriver.vendor: PaloAltoDriver,
    LinuxDriver.vendor: LinuxDriver,
}


def available_drivers() -> list[str]:
    """Lista los vendors registrados."""
    return sorted(DRIVER_CLASSES)


def get_driver(vendor: str) -> BaseDeviceDriver:
    """Devuelve la instancia del driver de un vendor."""
    driver_class = DRIVER_CLASSES.get((vendor or "").lower())
    if driver_class is None:
        raise KeyError(f"Vendor sin driver registrado: {vendor}")
    return driver_class()
