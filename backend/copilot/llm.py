"""Cliente LLM compatible con OpenAI.

Este trafico es saliente hacia el proveedor LLM elegido por el usuario, no hacia un dispositivo de red: la politica de solo lectura de backend/core/safety.py no aplica aqui.
"""

from __future__ import annotations

import httpx


class LlmError(RuntimeError):
    """Fallo al llamar al proveedor LLM."""


class LlmClient:
    """Cliente minimo de chat completions compatible con OpenAI."""

    def __init__(
        self,
        api_key: str,
        base_url: str,
        model: str,
        timeout: int = 30,
        max_tokens: int = 800,
    ) -> None:
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout
        self.max_tokens = max_tokens

    def chat(self, system_prompt: str, user_prompt: str) -> str:
        """Envia el prompt y devuelve la respuesta del modelo."""
        url = f"{self.base_url}/chat/completions"
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": 0.2,
            "max_tokens": self.max_tokens,
        }
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}",
        }
        try:
            with httpx.Client(timeout=self.timeout) as client:
                response = client.post(url, json=payload, headers=headers)
                response.raise_for_status()
                data = response.json()
        except httpx.HTTPError as exc:
            raise LlmError(str(exc)) from exc
        except (KeyError, IndexError, ValueError) as exc:
            raise LlmError(f"Respuesta inesperada del proveedor: {exc}") from exc
        try:
            return str(data["choices"][0]["message"]["content"]).strip()
        except (KeyError, IndexError, TypeError) as exc:
            raise LlmError(f"Respuesta sin contenido: {exc}") from exc
