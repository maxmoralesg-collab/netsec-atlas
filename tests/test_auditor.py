"""Pruebas del motor de auditoria: las 18 fallas inyectadas."""

from __future__ import annotations

import re

import pytest

from backend.engine.auditor import RULES
from backend.engine.auditor_context import AuditContext

# Regla -> (severidad esperada, equipos esperados, enlace esperado o None)
EXPECTED_FINDINGS = {
    "F-01": ("HIGH", {"CORE-CISCO-01", "DIST-HUAWEI-01"}, "trunk"),
    "F-02": ("MEDIUM", {"CORE-CISCO-01", "DIST-HUAWEI-01"}, "trunk"),
    "F-03": ("MEDIUM", {"CORE-CISCO-01", "DIST-HUAWEI-01"}, "mtu"),
    "F-04": ("MEDIUM", {"ACC-ARUBA-01", "ACC-CISCO-02"}, "duplex"),
    "F-05": ("LOW", {"DIST-HUAWEI-01", "ACC-ARUBA-01"}, "asimetrico"),
    "F-06": ("HIGH", {"CORE-CISCO-01", "RTR-ISP-MK01"}, "ospf"),
    "F-07": ("HIGH", {"ACC-CISCO-02", "BRANCH-MK-02"}, "subred"),
    "F-08": ("CRITICAL", {"CORE-CISCO-01", "DIST-HUAWEI-01"}, "stp"),
    "F-09": ("HIGH", {"ACC-CISCO-02"}, "root"),
    "F-10": ("MEDIUM", {"ACC-ARUBA-01"}, "acceso"),
    "F-11": ("HIGH", None, "ciclo"),
    "F-12": ("HIGH", {"ACC-CISCO-02"}, "telnet"),
    "F-13": ("HIGH", {"DIST-HUAWEI-01"}, "snmp"),
    "F-14": ("CRITICAL", {"BRANCH-MK-02"}, "winbox"),
    "F-15": ("MEDIUM", {"RTR-ISP-MK01"}, "dns"),
    "F-16": ("CRITICAL", {"FW-EDGE-FORTI01"}, "any-any"),
    "F-17": ("HIGH", {"FW-EDGE-FORTI01"}, "admin"),
}


def _base_id(finding_id: str) -> str:
    """Identificador base de la regla (F-01, F-02, ...).

    El identificador del hallazgo lleva un sufijo derivado de su contenido, asi que
    la regla se recupera por prefijo y no por igualdad exacta.
    """
    match = re.match(r"^(F-\d+|X)", finding_id)
    return match.group(1) if match else finding_id


def _by_id(graph):
    """Hallazgos agrupados por identificador base de la regla."""
    grouped: dict[str, list] = {}
    for finding in graph.findings:
        grouped.setdefault(_base_id(finding.id), []).append(finding)
    return grouped


@pytest.mark.parametrize("finding_id", sorted(EXPECTED_FINDINGS))
def test_falla_inyectada_detectada(graph, finding_id):
    findings = _by_id(graph)
    assert finding_id in findings, f"No se detecto la falla {finding_id}"
    severity, devices, marker = EXPECTED_FINDINGS[finding_id]
    coincidencias = []
    for finding in findings[finding_id]:
        if devices is not None and set(finding.devices) != devices:
            continue
        blob = (finding.title + " " + finding.description).lower()
        if marker.lower() not in blob:
            continue
        coincidencias.append(finding)
    assert len(coincidencias) == 1, (
        f"La falla {finding_id} debe resolverse a un unico hallazgo con la evidencia "
        f"esperada, se encontraron {len(coincidencias)}"
    )
    finding = coincidencias[0]
    assert finding.severity.value == severity
    if devices is not None:
        assert set(finding.devices) == devices
    blob = (finding.title + " " + finding.description).lower()
    assert marker.lower() in blob, f"La evidencia de {finding_id} no menciona {marker}"
    assert finding.remediation
    assert "no ejecuta" in finding.remediation.lower()
    for finding in findings[finding_id]:
        assert finding.severity.value == severity


def test_reglas_cubren_las_18_fallas():
    assert len(RULES) == 18
    assert "cve.vulnerable_or_outdated" in RULES


def test_categorias_de_las_alertas(graph):
    categorias = {finding.category.value for finding in graph.findings}
    for expected in (
        "incompatibility",
        "loop",
        "cli_hardening",
        "firewall_policy",
        "cve_update",
    ):
        assert expected in categorias


def test_evidencia_cli_presente(graph):
    for finding in graph.findings:
        assert finding.evidence_cli, f"{finding.id} sin evidencia CLI"


def test_alertas_cve_con_id_F18(graph):
    cve_findings = [f for f in graph.findings if f.id.startswith("F-18")]
    assert cve_findings
    assert any("CVE-2024-21762" in f.title for f in cve_findings)


def test_severidad_por_nodo(graph):
    severities = {node.id: node.severity for node in graph.nodes}
    assert severities["FW-EDGE-FORTI01"] == "CRITICAL"
    assert severities["BRANCH-MK-02"] == "CRITICAL"
    assert severities["ACC-ARUBA-01"] in {"CRITICAL", "HIGH"}


def test_ciclo_l2_detectado_con_los_cuatro_equipos(graph):
    ciclo = next(f for f in graph.findings if _base_id(f.id) == "F-11")
    assert set(ciclo.devices) == {
        "CORE-CISCO-01",
        "DIST-HUAWEI-01",
        "ACC-ARUBA-01",
        "ACC-CISCO-02",
    }


# ----------------------------------------------------------------------
# Matriz de reglas: casos positivos y negativos sobre contextos sinteticos.
# Los casos negativos son los importantes: cada regla debe callar cuando la
# evidencia no sostiene el hallazgo.
# ----------------------------------------------------------------------


def _device(device_id, **kwargs):
    from backend.models.schemas import Device

    data = {"id": device_id, "vendor": "cisco", "role": "access_switch"}
    data.update(kwargs)
    return Device(**data)


def _interface(device_id, name, **kwargs):
    from backend.models.schemas import Interface

    return Interface(device_id=device_id, name=name, **kwargs)


def _link(link_id, a_device, a_interface, b_device, b_interface, **kwargs):
    from backend.models.schemas import Link

    data = {
        "id": link_id,
        "a_device_id": a_device,
        "a_interface": a_interface,
        "b_device_id": b_device,
        "b_interface": b_interface,
    }
    data.update(kwargs)
    return Link(**data)


def _policy(**kwargs):
    from backend.models.schemas import FirewallPolicy

    data = {"device_id": "FW-EDGE-FORTI01", "policy_id": "1", "action": "accept"}
    data.update(kwargs)
    return FirewallPolicy(**data)


def _context(devices=(), interfaces=None, links=(), policies=None, configs=None, edges=()):
    from backend.engine.auditor_context import AuditContext

    return AuditContext(
        devices={device.id: device for device in devices},
        interfaces=interfaces or {},
        links=list(links),
        policies=policies or {},
        configs=configs or {},
        directed_edges=set(edges),
    )


def _rules(findings):
    return [finding["rule"] for finding in findings]


# ---------------------------------------------------------------- LOOP


def test_stp_rapid_pvst_dispara_el_conflicto_pvst_mstp():
    from backend.engine.analyzers import loops

    ctx = _context(
        devices=[
            _device("CORE", role="core_switch"),
            _device("DIST", vendor="huawei", role="distribution_switch"),
        ],
        interfaces={
            "CORE": [_interface("CORE", "Gi1/0/1", stp_mode="rapid-pvst")],
            "DIST": [_interface("DIST", "XGE1/0/1", stp_mode="mstp")],
        },
        links=[_link("L1", "CORE", "Gi1/0/1", "DIST", "XGE1/0/1")],
    )
    findings = loops.analyze(ctx)
    assert loops.RULE_MODE_CONFLICT in _rules(findings)
    evidence = " ".join(
        line for finding in findings for line in finding["evidence"]
    ).lower()
    assert "rapid-pvst" in evidence


def test_stp_sin_modo_en_un_extremo_no_dispara_el_conflicto():
    from backend.engine.analyzers import loops

    ctx = _context(
        devices=[
            _device("CORE", role="core_switch"),
            _device("DIST", vendor="huawei", role="distribution_switch"),
        ],
        interfaces={
            "CORE": [_interface("CORE", "Gi1/0/1", stp_mode="rapid-pvst")],
            "DIST": [_interface("DIST", "XGE1/0/1", stp_mode="")],
        },
        links=[_link("L1", "CORE", "Gi1/0/1", "DIST", "XGE1/0/1")],
    )
    assert loops.RULE_MODE_CONFLICT not in _rules(loops.analyze(ctx))


def test_acceso_con_prioridad_32768_no_es_root_bridge():
    from backend.engine.analyzers import loops

    ctx = _context(
        devices=[
            _device("CORE", role="core_switch"),
            _device("ACC", role="access_switch"),
        ],
        interfaces={
            "CORE": [_interface("CORE", "Gi1/0/1", stp_priority=None)],
            "ACC": [_interface("ACC", "Gi0/1", stp_priority=32768)],
        },
    )
    assert loops.RULE_ACCESS_ROOT not in _rules(loops.analyze(ctx))


def test_acceso_mas_prioritario_que_el_core_es_root_bridge():
    from backend.engine.analyzers import loops

    ctx = _context(
        devices=[
            _device("CORE", role="core_switch"),
            _device("ACC", role="access_switch"),
        ],
        interfaces={
            "CORE": [_interface("CORE", "Gi1/0/1", stp_priority=None)],
            "ACC": [_interface("ACC", "Gi0/1", stp_priority=4096)],
        },
    )
    findings = loops.analyze(ctx)
    assert loops.RULE_ACCESS_ROOT in _rules(findings)
    finding = next(f for f in findings if f["rule"] == loops.RULE_ACCESS_ROOT)
    evidence = " ".join(finding["evidence"])
    assert "4096" in evidence
    assert "32768" in evidence


def test_acceso_menos_prioritario_que_el_core_no_es_root_bridge():
    from backend.engine.analyzers import loops

    ctx = _context(
        devices=[
            _device("CORE", role="core_switch"),
            _device("ACC", role="access_switch"),
        ],
        interfaces={
            "CORE": [_interface("CORE", "Gi1/0/1", stp_priority=2048)],
            "ACC": [_interface("ACC", "Gi0/1", stp_priority=4096)],
        },
    )
    assert loops.RULE_ACCESS_ROOT not in _rules(loops.analyze(ctx))


def _l2_cycle(stp_port_state: str = "") -> AuditContext:
    devices = [
        _device("A", role="core_switch"),
        _device("B", vendor="huawei", role="distribution_switch"),
        _device("C", role="access_switch"),
    ]
    interfaces = {
        "A": [_interface("A", "Gi1", stp_port_state=stp_port_state)],
        "B": [_interface("B", "XGE1", stp_port_state=stp_port_state)],
        "C": [_interface("C", "Gi0", stp_port_state=stp_port_state)],
    }
    links = [
        _link("L1", "A", "Gi1", "B", "XGE1"),
        _link("L2", "B", "XGE1", "C", "Gi0"),
        _link("L3", "C", "Gi0", "A", "Gi1"),
    ]
    return _context(devices=devices, interfaces=interfaces, links=links)


def test_ciclo_l2_con_puerto_bloqueado_no_es_hallazgo():
    from backend.engine.analyzers import loops

    ctx = _l2_cycle(stp_port_state="blocking")
    assert loops.RULE_CYCLE not in _rules(loops.analyze(ctx))


def test_ciclo_l2_con_estado_desconocido_no_afirma_que_no_hay_bloqueo():
    from backend.engine.analyzers import loops

    ctx = _l2_cycle(stp_port_state="")
    findings = loops.analyze(ctx)
    assert loops.RULE_CYCLE in _rules(findings)
    finding = next(f for f in findings if f["rule"] == loops.RULE_CYCLE)
    assert "Ninguna interfaz del ciclo figura como bloqueada" not in finding["description"]
    assert "desconocido" in finding["description"].lower()


def test_ciclo_l2_con_estado_conocido_sin_bloqueo_si_lo_afirma():
    from backend.engine.analyzers import loops

    ctx = _l2_cycle(stp_port_state="forwarding")
    findings = loops.analyze(ctx)
    finding = next(f for f in findings if f["rule"] == loops.RULE_CYCLE)
    assert "Ninguna interfaz del ciclo figura como bloqueada" in finding["description"]


# ------------------------------------------------------- INCOMPATIBILITY


def test_trunk_l2_con_svi_distintas_no_reporta_subred():
    from backend.engine.analyzers import incompatibility

    ctx = _context(
        devices=[
            _device("CORE", role="core_switch"),
            _device("ACC", role="access_switch"),
        ],
        interfaces={
            "CORE": [
                _interface(
                    "CORE",
                    "Gi1/0/24",
                    mode="trunk",
                    ip_address="10.20.10.1",
                    prefix_len=24,
                )
            ],
            "ACC": [
                _interface(
                    "ACC",
                    "Gi0/24",
                    mode="trunk",
                    ip_address="10.30.10.1",
                    prefix_len=24,
                )
            ],
        },
        links=[
            _link(
                "L1",
                "CORE",
                "Gi1/0/24",
                "ACC",
                "Gi0/24",
                layer="L2",
                subnet_a="10.20.10.0/24",
                subnet_b="10.30.10.0/24",
            )
        ],
    )
    assert incompatibility.RULE_SUBNET not in _rules(incompatibility.analyze(ctx))


def test_subred_31_divergente_no_reporta_subred():
    from backend.engine.analyzers import incompatibility

    ctx = _context(
        devices=[
            _device("A", role="router"),
            _device("B", role="router"),
        ],
        interfaces={
            "A": [_interface("A", "e0", ip_address="192.0.2.1", prefix_len=31)],
            "B": [_interface("B", "e0", ip_address="192.0.2.9", prefix_len=31)],
        },
        links=[
            _link(
                "L1",
                "A",
                "e0",
                "B",
                "e0",
                layer="L3",
                subnet_a="192.0.2.0/31",
                subnet_b="192.0.2.8/31",
            )
        ],
    )
    assert incompatibility.RULE_SUBNET not in _rules(incompatibility.analyze(ctx))


def test_subred_30_divergente_en_l3_si_reporta_subred():
    from backend.engine.analyzers import incompatibility

    ctx = _context(
        devices=[
            _device("A", role="router"),
            _device("B", role="router"),
        ],
        interfaces={
            "A": [_interface("A", "e0", ip_address="192.0.2.1", prefix_len=30)],
            "B": [_interface("B", "e0", ip_address="192.0.2.5", prefix_len=30)],
        },
        links=[
            _link(
                "L1",
                "A",
                "e0",
                "B",
                "e0",
                layer="L3",
                subnet_a="192.0.2.0/30",
                subnet_b="192.0.2.4/30",
            )
        ],
    )
    assert incompatibility.RULE_SUBNET in _rules(incompatibility.analyze(ctx))


def test_mtu_declarado_en_un_solo_extremo_no_reporta_mtu():
    from backend.engine.analyzers import incompatibility

    ctx = _context(
        devices=[
            _device("A", role="router"),
            _device("B", role="router"),
        ],
        interfaces={
            "A": [_interface("A", "e0", mtu=1500)],
            "B": [_interface("B", "e0", mtu=None)],
        },
        links=[_link("L1", "A", "e0", "B", "e0", layer="L3")],
    )
    assert incompatibility.RULE_MTU not in _rules(incompatibility.analyze(ctx))


def test_mtu_efectivo_divergente_reporta_mtu():
    from backend.engine.analyzers import incompatibility

    ctx = _context(
        devices=[
            _device("A", role="router"),
            _device("B", role="router"),
        ],
        interfaces={
            "A": [_interface("A", "e0", mtu=None)],
            "B": [_interface("B", "e0", mtu=9000)],
        },
        links=[_link("L1", "A", "e0", "B", "e0", layer="L3")],
    )
    findings = incompatibility.analyze(ctx)
    assert incompatibility.RULE_MTU in _rules(findings)
    finding = next(f for f in findings if f["rule"] == incompatibility.RULE_MTU)
    assert "1500" in " ".join(finding["evidence"])


def test_pvid_por_defecto_de_vrp_se_compara_con_la_vlan_1():
    from backend.engine.analyzers import incompatibility

    def _ctx(cisco_native):
        return _context(
            devices=[
                _device("CORE", role="core_switch"),
                _device("DIST", vendor="huawei", role="distribution_switch"),
            ],
            interfaces={
                "CORE": [
                    _interface("CORE", "Gi1/0/24", mode="trunk", native_vlan=cisco_native)
                ],
                "DIST": [_interface("DIST", "XGE1/0/24", mode="trunk", native_vlan=None)],
            },
            links=[_link("L1", "CORE", "Gi1/0/24", "DIST", "XGE1/0/24")],
        )

    assert incompatibility.RULE_NATIVE_VLAN not in _rules(
        incompatibility.analyze(_ctx(1))
    )
    assert incompatibility.RULE_NATIVE_VLAN in _rules(incompatibility.analyze(_ctx(99)))


def test_vlan_nativa_sin_dato_en_un_extremo_no_se_compara():
    from backend.engine.analyzers import incompatibility

    ctx = _context(
        devices=[
            _device("CORE", role="core_switch"),
            _device("DIST", vendor="aruba", role="distribution_switch"),
        ],
        interfaces={
            "CORE": [_interface("CORE", "Gi1/0/24", mode="trunk", native_vlan=10)],
            "DIST": [_interface("DIST", "1/1/24", mode="trunk", native_vlan=None)],
        },
        links=[_link("L1", "CORE", "Gi1/0/24", "DIST", "1/1/24")],
    )
    assert incompatibility.RULE_NATIVE_VLAN not in _rules(incompatibility.analyze(ctx))


def test_descubrimiento_asimetrico_es_generico_y_no_exige_fabricante():
    from backend.engine.analyzers import incompatibility

    ctx = _context(
        devices=[
            _device("A", role="access_switch"),
            _device("B", role="access_switch"),
        ],
        interfaces={
            "A": [_interface("A", "Gi0/1")],
            "B": [_interface("B", "Gi0/1", lldp_enabled=True)],
        },
        links=[_link("L1", "A", "Gi0/1", "B", "Gi0/1", one_sided=True)],
        edges={("A", "gi0/1", "B")},
    )
    findings = incompatibility.analyze(ctx)
    assert incompatibility.RULE_ASYMMETRIC in _rules(findings)
    finding = next(f for f in findings if f["rule"] == incompatibility.RULE_ASYMMETRIC)
    assert "B" in finding["description"]


# ------------------------------------------------------- FIREWALL POLICY


def _fw_context(policy):
    return _context(
        devices=[_device("FW-EDGE-FORTI01", vendor="fortinet", role="firewall")],
        policies={"FW-EDGE-FORTI01": [policy]},
    )


def test_any_any_con_campos_de_direccion_detectado():
    from backend.engine.analyzers import firewall_policy

    ctx = _fw_context(
        _policy(
            policy_id="1",
            name="any-any",
            src="any",
            dst="any",
            srcaddr="all",
            dstaddr="all",
            srcintf="any",
            dstintf="any",
        )
    )
    findings = firewall_policy.analyze(ctx)
    assert firewall_policy.RULE_ANY_ANY in _rules(findings)
    finding = next(f for f in findings if f["rule"] == firewall_policy.RULE_ANY_ANY)
    assert "srcaddr=all" in " ".join(finding["evidence"])


def test_any_any_restringido_no_detectado():
    from backend.engine.analyzers import firewall_policy

    ctx = _fw_context(
        _policy(
            policy_id="1",
            name="restringida",
            src="any",
            dst="any",
            srcaddr="10.0.0.0/8",
            dstaddr="all",
            srcintf="any",
            dstintf="any",
        )
    )
    assert firewall_policy.RULE_ANY_ANY not in _rules(firewall_policy.analyze(ctx))


def test_any_any_con_utm_o_ips_no_detectado():
    from backend.engine.analyzers import firewall_policy

    ctx = _fw_context(
        _policy(
            policy_id="1",
            name="any-any",
            src="any",
            dst="any",
            srcaddr="all",
            dstaddr="all",
            srcintf="any",
            dstintf="any",
            utm_enabled=True,
        )
    )
    assert firewall_policy.RULE_ANY_ANY not in _rules(firewall_policy.analyze(ctx))


def test_any_any_limitado_a_una_zona_no_detectado():
    from backend.engine.analyzers import firewall_policy

    ctx = _fw_context(
        _policy(
            policy_id="2",
            name="admin-wan",
            src="any",
            dst="wan1",
            srcaddr="all",
            dstaddr="all",
            srcintf="any",
            dstintf="wan1",
        )
    )
    assert firewall_policy.RULE_ANY_ANY not in _rules(firewall_policy.analyze(ctx))


# --------------------------------------------------------- CLI HARDENING


def _mikrotik_context(config, interface_name="ether1", description="WAN ISP"):
    return _context(
        devices=[_device("BRANCH-MK-02", vendor="mikrotik", role="branch_router")],
        interfaces={
            "BRANCH-MK-02": [
                _interface("BRANCH-MK-02", interface_name, description=description)
            ]
        },
        configs={"BRANCH-MK-02": config},
    )


def test_community_fuerte_no_reportada():
    from backend.engine.analyzers import cli_hardening

    ctx = _context(
        devices=[
            _device(
                "ACC-CISCO-02",
                os_name="IOS",
                snmp_community_present=True,
                snmp_community_weak=False,
            )
        ],
        configs={"ACC-CISCO-02": "snmp-server community S3cret-Str0ng RO"},
    )
    assert cli_hardening.RULE_SNMP not in _rules(cli_hardening.analyze(ctx))


def test_community_debil_reportada():
    from backend.engine.analyzers import cli_hardening

    ctx = _context(
        devices=[
            _device(
                "DIST-HUAWEI-01",
                vendor="huawei",
                snmp_community_present=True,
                snmp_community_weak=True,
            )
        ],
        configs={"DIST-HUAWEI-01": "snmp-agent community read ***REDACTED***"},
    )
    findings = cli_hardening.analyze(ctx)
    assert cli_hardening.RULE_SNMP in _rules(findings)
    finding = next(f for f in findings if f["rule"] == cli_hardening.RULE_SNMP)
    assert finding["evidence"]


def test_administracion_en_wan_es_critical():
    from backend.engine.analyzers import cli_hardening

    config = (
        "/ip service\n"
        "add disabled=no name=winbox port=8291\n"
        "/ip firewall filter\n"
        "add chain=input action=accept in-interface=ether1 protocol=tcp dst-port=8291\n"
    )
    ctx = _mikrotik_context(config)
    findings = cli_hardening.analyze(ctx)
    finding = next(f for f in findings if f["rule"] == cli_hardening.RULE_MGMT_WAN)
    assert finding["severity"] == "CRITICAL"


def test_administracion_fuera_de_wan_no_es_critical():
    from backend.engine.analyzers import cli_hardening

    config = (
        "/ip service\n"
        "add disabled=no name=winbox port=8291\n"
        "/ip firewall filter\n"
        "add chain=input action=accept in-interface=ether2 protocol=tcp dst-port=8291\n"
    )
    ctx = _mikrotik_context(config, interface_name="ether2", description="UPLINK LAN")
    findings = cli_hardening.analyze(ctx)
    finding = next(f for f in findings if f["rule"] == cli_hardening.RULE_MGMT_WAN)
    assert finding["severity"] == "HIGH"


def test_todas_las_reglas_wan_se_reportan():
    from backend.engine.analyzers import cli_hardening

    config = (
        "/ip service\n"
        "add disabled=no name=winbox port=8291\n"
        "add disabled=no name=api port=8728\n"
        "/ip firewall filter\n"
        "add chain=input action=accept in-interface=ether1 protocol=tcp dst-port=8291\n"
        "add chain=input action=accept in-interface=ether1 protocol=tcp dst-port=8728\n"
    )
    ctx = _mikrotik_context(config)
    findings = [
        f for f in cli_hardening.analyze(ctx) if f["rule"] == cli_hardening.RULE_MGMT_WAN
    ]
    assert len(findings) == 2


def test_mikrotik_tolera_el_orden_de_las_claves():
    from backend.engine.analyzers import cli_hardening

    config = (
        "/ip service\n"
        "add disabled=no name=winbox port=8291\n"
        "/ip firewall filter\n"
        "add action=accept chain=input protocol=tcp dst-port=8291 in-interface=ether1\n"
    )
    ctx = _mikrotik_context(config)
    findings = cli_hardening.analyze(ctx)
    assert cli_hardening.RULE_MGMT_WAN in _rules(findings)


def test_servicio_deshabilitado_no_se_reporta():
    from backend.engine.analyzers import cli_hardening

    config = (
        "/ip service\n"
        "add disabled=yes name=winbox port=8291\n"
        "/ip firewall filter\n"
        "add chain=input action=accept in-interface=ether1 protocol=tcp dst-port=8291\n"
    )
    ctx = _mikrotik_context(config)
    assert cli_hardening.RULE_MGMT_WAN not in _rules(cli_hardening.analyze(ctx))


# ------------------------------------------------------------------- CVE


def test_ios_usa_la_plataforma_ios_para_el_firmware_pendiente(tmp_path):
    import json

    from backend.engine.analyzers import cve_update
    from backend.engine.cve_checker import CveChecker

    advisories = tmp_path / "advisories.json"
    advisories.write_text(
        json.dumps(
            {
                "ios": {
                    "vendor": "cisco",
                    "recommended_version": "15.6.3",
                    "summary": "IOS 15.2 anterior al train recomendado",
                    "url": "https://example.org/advisories",
                }
            }
        ),
        encoding="utf-8",
    )
    checker = CveChecker(advisories_path=advisories)
    ctx = _context(
        devices=[
            _device(
                "ACC-CISCO-02",
                os_name="IOS",
                os_version="15.2",
                role="access_switch",
            )
        ]
    )
    findings, alerts = cve_update.analyze(ctx, checker)
    assert any(alert.cve_id == "UPDATE-IOS" for alert in alerts)
    assert any(
        finding["title"].startswith("Firmware pendiente") for finding in findings
    )


def test_plataforma_canonica_de_ios_xe():
    from backend.engine.analyzers import cve_update

    device = _device("CORE", os_name="IOS XE", os_version="17.6.3")
    assert cve_update.platform_key(device) == "ios-xe"


# ------------------------------------------- AISLAMIENTO E IDENTIFICADORES


def _analizador_que_falla(ctx):
    raise RuntimeError("fallo simulado del analizador")


def test_un_analizador_que_falla_no_impide_el_resto(monkeypatch, scan_result):
    from backend.engine import auditor as auditor_mod

    monkeypatch.setattr(auditor_mod.incompatibility, "analyze", _analizador_que_falla)
    auditor = auditor_mod.Auditor()
    ctx = auditor.build_context(scan_result.snapshots)
    findings, alerts, failures = auditor.audit(ctx, list(scan_result.graph.edges))
    assert failures, "el fallo del analizador debe quedar registrado"
    assert failures[0]["rule"] == "incompatibility"
    assert "fallo simulado" in failures[0]["error"]
    assert findings, "los demas analizadores deben seguir produciendo hallazgos"
    assert alerts, "el verificador de CVEs tambien debe seguir"


def test_el_snapshot_se_persiste_aunque_falle_un_analizador(monkeypatch, storage):
    from backend.engine import auditor as auditor_mod
    from backend.engine.scanner import Scanner

    monkeypatch.setattr(auditor_mod.incompatibility, "analyze", _analizador_que_falla)
    scanner = Scanner(storage=storage)
    result = scanner.scan("mock_lab")
    assert result.status == "partial"
    assert result.snapshot_id, "el snapshot debe persistirse pese al fallo"
    assert any(error.get("kind") == "analyzer" for error in result.errors)


def test_los_identificadores_son_estables_entre_dos_auditorias(scan_result):
    from backend.engine.auditor import Auditor

    auditor = Auditor()
    ctx = auditor.build_context(scan_result.snapshots)
    enlaces = list(scan_result.graph.edges)
    primera, _, _ = auditor.audit(ctx, enlaces)
    segunda, _, _ = auditor.audit(ctx, enlaces)
    ids_primera = {finding.id for finding in primera}
    ids_segunda = {finding.id for finding in segunda}
    assert ids_primera == ids_segunda
    for finding in primera:
        assert re.match(r"^(F-\d+|X)-[0-9a-f]{8}$", finding.id)


def test_el_identificador_cambia_si_cambia_el_contenido_del_hallazgo(scan_result):
    from backend.engine.auditor import Auditor

    auditor = Auditor()
    ctx = auditor.build_context(scan_result.snapshots)
    enlaces = list(scan_result.graph.edges)
    original, _, _ = auditor.audit(ctx, enlaces)
    modificados = [link.model_copy(update={"id": link.id + "-OTRO"}) for link in enlaces]
    cambiado, _, _ = auditor.audit(ctx, modificados)
    assert {f.id for f in original} != {f.id for f in cambiado}


def test_el_estado_de_las_interfaces_se_propaga_al_enlace():
    """Un puerto en shutdown deja el enlace caido, no activo."""
    from backend.engine.topology_builder import build_graph
    from backend.models.schemas import Neighbor

    devices = {
        "A": _device("A", hostname="A", role="access_switch"),
        "B": _device("B", hostname="B", role="access_switch"),
    }
    interfaces = {
        "A": [_interface("A", "Gi1", is_up=False)],
        "B": [_interface("B", "Gi1", is_up=True)],
    }
    neighbors = {
        "A": [
            Neighbor(
                local_device_id="A",
                local_interface="Gi1",
                remote_hostname="B",
                remote_interface="Gi1",
            )
        ],
        "B": [
            Neighbor(
                local_device_id="B",
                local_interface="Gi1",
                remote_hostname="A",
                remote_interface="Gi1",
            )
        ],
    }
    graph = build_graph(devices, interfaces, neighbors)
    assert len(graph.edges) == 1
    assert graph.edges[0].up is False
