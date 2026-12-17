"""El contrato de roles y vendors cubre servidores, hosts y nubes."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from backend.models.schemas import Device, DeviceRole, Vendor


def test_el_rol_servidor_existe():
    assert DeviceRole.SERVER.value == "server"
    assert DeviceRole.HOST.value == "host"
    assert DeviceRole.CLOUD.value == "cloud"


def test_el_vendor_linux_existe():
    assert Vendor.LINUX.value == "linux"


@pytest.mark.parametrize("role", ["server", "host", "cloud"])
def test_un_equipo_acepta_los_roles_nuevos(role):
    device = Device(id="X-1", vendor=Vendor.LINUX, role=role)
    assert device.role.value == role


def test_un_vendor_desconocido_sigue_siendo_rechazado():
    with pytest.raises(ValidationError):
        Device(id="X-1", vendor="juniper", role="server")
