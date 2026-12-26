"""Agente tecnico: modo determinista local y modo LLM BYOK.

El modo determinista funciona sin red y sin API key. El modo LLM usa el proveedor
compatible con OpenAI configurado por el usuario. Si el LLM falla, la respuesta degrada
al modo determinista sin devolver un error.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from ..core.config import get_settings
from ..core.logging import get_logger
from ..models.schemas import Finding, TopologyGraph
from .llm import LlmClient, LlmError
from .prompts import CONTEXT_TEMPLATE, SYSTEM_PROMPT

LOGGER = get_logger(__name__)


@dataclass
class CopilotAnswer:
    answer: str
    mode: str = "deterministic"
    sources: list[str] = field(default_factory=list)
    commands: list[str] = field(default_factory=list)
    degraded: bool = False

    def as_dict(self) -> dict:
        return {
            "answer": self.answer,
            "mode": self.mode,
            "sources": self.sources,
            "commands": self.commands,
            "degraded": self.degraded,
        }


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Copilot:
    """Responde preguntas de diagnostico sobre la topologia y los hallazgos."""

    def __init__(self, settings=None) -> None:
        self.settings = settings or get_settings()

    # ------------------------------------------------------------------
    def analyze(
        self,
        question: str,
        graph: TopologyGraph,
        findings: list[Finding],
        device_id: str | None = None,
        finding_id: str | None = None,
        device_config: str = "",
        device_label: str = "",
    ) -> CopilotAnswer:
        relevant = self._select(findings, device_id, finding_id)
        if self.settings.llm_enabled:
            try:
                client = LlmClient(
                    api_key=self.settings.llm_api_key,
                    base_url=self.settings.llm_base_url,
                    model=self.settings.llm_model,
                    timeout=self.settings.llm_timeout,
                )
                prompt = self._build_prompt(question, graph, relevant, device_config, device_label)
                answer = client.chat(SYSTEM_PROMPT, prompt)
                return CopilotAnswer(
                    answer=answer,
                    mode="llm",
                    sources=[f.id for f in relevant],
                    commands=self._commands(relevant),
                    degraded=False,
                )
            except LlmError as exc:
                LOGGER.warning("El copiloto LLM fallo y degrada a modo determinista: %s", exc)
                fallback = self._deterministic(question, relevant, device_label)
                fallback.degraded = True
                return fallback
        return self._deterministic(question, relevant, device_label)

    # ------------------------------------------------------------------
    def _select(
        self, findings: list[Finding], device_id: str | None, finding_id: str | None
    ) -> list[Finding]:
        if finding_id:
            return [f for f in findings if f.id == finding_id]
        if device_id:
            # Un equipo sin hallazgos no arrastra los hallazgos de los demas.
            return [f for f in findings if device_id in f.devices]
        return list(findings)

    def _deterministic(
        self, question: str, findings: list[Finding], device_label: str = ""
    ) -> CopilotAnswer:
        if not findings:
            alcance = f" del equipo {device_label}" if device_label else ""
            return CopilotAnswer(
                answer=(
                    f"No hay hallazgos vigentes{alcance}. La red no reporta "
                    "incompatibilidades, bucles, brechas de hardening ni CVEs conocidos "
                    f"en este momento. Pregunta de referencia: {question}"
                ),
                mode="deterministic",
                degraded=False,
            )
        critical = [f for f in findings if f.severity.value == "CRITICAL"]
        lines = [
            f"Analisis determinista de NetSec Atlas ({_now()}).",
            f"Consulta: {question}",
            f"Hallazgos relevantes: {len(findings)} "
            f"({len(critical)} criticos).",
            "",
        ]
        for finding in sorted(
            findings, key=lambda f: ["CRITICAL", "HIGH", "MEDIUM", "LOW"].index(f.severity.value)
        ):
            lines.append(
                f"[{finding.severity.value}] {finding.id} - {finding.title}"
            )
            lines.append(f"  {finding.description}")
            if finding.evidence_cli:
                lines.append("  Evidencia:")
                lines.extend(f"    - {item}" for item in finding.evidence_cli[:4])
            if finding.remediation:
                lines.append(f"  Remediacion: {finding.remediation}")
            lines.append("")
        lines.append(
            "Las remediaciones son guias: NetSec Atlas nunca escribe en los equipos."
        )
        return CopilotAnswer(
            answer="\n".join(lines),
            mode="deterministic",
            sources=[f.id for f in findings],
            commands=self._commands(findings),
            degraded=False,
        )

    def _commands(self, findings: list[Finding]) -> list[str]:
        commands: list[str] = []
        for finding in findings:
            for item in finding.evidence_cli:
                if item.strip().startswith(("show ", "get ", "display ", "diagnose ")):
                    commands.append(item.strip())
        seen: set[str] = set()
        unique: list[str] = []
        for command in commands:
            if command not in seen:
                seen.add(command)
                unique.append(command)
        return unique[:12]

    def _build_prompt(
        self,
        question: str,
        graph: TopologyGraph,
        findings: list[Finding],
        device_config: str,
        device_label: str,
    ) -> str:
        topology_lines = []
        for node in graph.nodes:
            topology_lines.append(
                f"- {node.label} ({node.id}): {node.vendor} {node.model} {node.os_version} "
                f"rol {node.role} severidad {node.severity}"
            )
        for edge in graph.edges:
            topology_lines.append(
                f"- enlace {edge.a_device_id}:{edge.a_interface} <-> "
                f"{edge.b_device_id}:{edge.b_interface} ({edge.layer}, {edge.discovery_protocol})"
            )
        finding_lines = []
        for finding in findings:
            finding_lines.append(
                f"- [{finding.severity.value}] {finding.id} {finding.title}: "
                f"{finding.description} (equipos: {', '.join(finding.devices)})"
            )
            finding_lines.append(f"  evidencia: {'; '.join(finding.evidence_cli[:4])}")
        config_excerpt = device_config[:4000] if device_config else "(sin configuracion)"
        return CONTEXT_TEMPLATE.format(
            mode=graph.mode,
            topology="\n".join(topology_lines) or "(sin topologia)",
            findings="\n".join(finding_lines) or "(sin hallazgos)",
            config=config_excerpt,
            question=f"{question}\nEquipo consultado: {device_label or 'general'}",
        )
