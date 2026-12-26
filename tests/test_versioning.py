"""Pruebas de la comparacion de versiones por familia de plataforma.

Cubren el sufijo de train (M-02) y el orden de las plataformas VRP (M-03), mas
los casos numericos que el motor de CVEs ya daba por buenos.
"""

from __future__ import annotations

from backend.core.versioning import compare_versions, version_below, version_in_ranges


# --------------------------------------------------------------- train


def test_el_sufijo_de_train_ordena_por_detras_de_la_version():
    assert compare_versions("12.4.15", "12.4.15a") < 0
    assert compare_versions("16.12.10", "16.12.10a") < 0
    assert compare_versions("17.6.6", "17.6.6a") < 0


def test_las_letras_de_train_se_ordenan_entre_si():
    assert compare_versions("12.4.15a", "12.4.15b") < 0
    assert compare_versions("12.4.15b", "12.4.15a") > 0
    assert compare_versions("12.4.15a", "12.4.15a") == 0


def test_un_equipo_en_16_12_10_sigue_dentro_del_rango_vulnerable():
    rangos = [{"introduced": "16.12", "fixed_exclusive": "16.12.10a"}]
    assert version_in_ranges("16.12.10", rangos) is True
    assert version_in_ranges("16.12.10a", rangos) is False
    assert version_in_ranges("16.12.9", rangos) is True


def test_un_equipo_en_17_6_3_sigue_dentro_del_rango_vulnerable():
    rangos = [{"introduced": "17.6", "fixed_exclusive": "17.6.6a"}]
    assert version_in_ranges("17.6.3", rangos) is True
    assert version_in_ranges("17.6.6a", rangos) is False


# ------------------------------------------------------------------ VRP


def test_el_numero_v_no_se_trata_como_un_ordinal():
    assert compare_versions("V800R018C00", "V200R021C00SP1", "vrp") < 0
    assert compare_versions("V200R021C00SP1", "V800R018C00", "vrp") > 0


def test_el_orden_de_plataformas_vrp():
    assert compare_versions("V100R001C00", "V200R001C00", "vrp") < 0
    assert compare_versions("V200R001C00", "V300R001C00", "vrp") < 0
    assert compare_versions("V800R018C00", "V200R021C00", "vrp") < 0


def test_dentro_de_la_misma_v_manda_el_desglose_rxxx_cxx():
    assert compare_versions("V800R018C00", "V800R021C00", "vrp") < 0
    assert compare_versions("V800R021C00", "V800R018C00", "vrp") > 0
    assert compare_versions("V200R021C00", "V200R021C00SP1", "vrp") < 0
    assert compare_versions("V800R018C00", "V800R018C00", "vrp") == 0


def test_el_vrp_abreviado_es_el_mismo_train():
    assert compare_versions("8.180", "V800R018C00", "vrp") == 0
    assert version_below("8.180", "V200R021C00SP1", "vrp") is True


# ------------------------------------------------------------- numericos


def test_los_casos_numericos_siguen_funcionando():
    assert compare_versions("17.6.3", "17.12.4") < 0
    assert compare_versions("17.12.4", "17.6.3") > 0
    assert compare_versions("12.4.15", "12.4.15") == 0
    assert compare_versions("7.2.4", "7.2.7") < 0
    assert compare_versions("10.10.0002", "10.10.1000") < 0
    assert compare_versions("16.12", "16.12.0") == 0


def test_firmware_pendiente_por_plataforma():
    assert version_below("7.2.4", "7.2.8") is True
    assert version_below("7.2.8", "7.2.8") is False
    assert version_below("17.6.3", "17.12.4") is True
