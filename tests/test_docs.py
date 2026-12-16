"""Los tres documentos de Fase 0 existen con las secciones exigidas."""

from __future__ import annotations

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]

REQUIRED_DOCS = {
    "PLAN_DESARROLLO.md": [
        "Fase 0",
        "Fase 1",
        "Fase 2",
        "Fase 3",
        "Fase 4",
        "Fase 5",
        "Fase 6",
        "Criterio",
        "Bitacora",
    ],
    "ARQUITECTURA.md": [
        "Device",
        "Interface",
        "Neighbor",
        "Link",
        "FirewallPolicy",
        "Finding",
        "CVEAlert",
        "TopologyGraph",
        "Contrato de API",
        "Safety harness",
    ],
    "VENDOR_KNOWLEDGE_BASE.md": [
        "Cisco",
        "Fortinet",
        "Huawei",
        "Aruba",
        "MikroTik",
        "PAN-OS",
    ],
}


def test_documentos_existen():
    for name in REQUIRED_DOCS:
        assert (PROJECT_ROOT / name).exists(), f"Falta el documento {name}"


def test_documentos_tienen_secciones():
    for name, sections in REQUIRED_DOCS.items():
        content = (PROJECT_ROOT / name).read_text(encoding="utf-8")
        for section in sections:
            assert section.lower() in content.lower(), f"{name} no menciona {section}"


def test_readme_presente():
    assert (PROJECT_ROOT / "README.md").exists()


def test_env_example_sin_secretos():
    content = (PROJECT_ROOT / ".env.example").read_text(encoding="utf-8")
    assert "LLM_API_KEY=" in content
    for line in content.splitlines():
        if line.startswith("LLM_API_KEY="):
            assert line.strip() == "LLM_API_KEY=", "El ejemplo no debe traer credenciales"
