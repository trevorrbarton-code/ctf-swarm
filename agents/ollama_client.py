"""
ollama_client.py — async wrapper around the Ollama REST API.
All agents share this. Each call is stateless; conversation
history is managed by the caller and passed in full each time.
"""

import httpx
import json
import asyncio
from typing import Optional
from rich.console import Console

console = Console()


class OllamaClient:
    def __init__(self, host: str, model: str, timeout: int = 300, max_tokens: int = 4096, temperature: float = 0.2):
        self.host = host.rstrip("/")
        self.model = model
        self.timeout = timeout
        self.max_tokens = max_tokens
        self.temperature = temperature

    async def chat(
        self,
        messages: list[dict],
        system: Optional[str] = None,
        temperature: Optional[float] = None,
    ) -> str:
        """
        Send a chat completion request to Ollama.
        messages: list of {"role": "user"|"assistant", "content": "..."}
        Returns the assistant's reply as a plain string.
        """
        payload = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "format": "json",   # force Ollama to output valid JSON every time
            "options": {
                "num_predict": self.max_tokens,
                "temperature": temperature if temperature is not None else self.temperature,
            },
        }
        if system:
            payload["system"] = system

        async with httpx.AsyncClient(timeout=self.timeout) as client:
            try:
                resp = await client.post(
                    f"{self.host}/api/chat",
                    json=payload,
                )
                resp.raise_for_status()
                data = resp.json()
                return data["message"]["content"].strip()
            except httpx.HTTPStatusError as e:
                console.print(f"[red]Ollama HTTP error: {e.response.status_code}[/red]")
                raise
            except httpx.ConnectError:
                console.print("[red]Cannot connect to Ollama. Is 'ollama serve' running?[/red]")
                raise

    async def complete(self, prompt: str, system: Optional[str] = None) -> str:
        """Single-turn convenience wrapper."""
        return await self.chat(
            messages=[{"role": "user", "content": prompt}],
            system=system,
        )

    async def health(self) -> bool:
        """Returns True if Ollama is reachable and the model is loaded."""
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                r = await client.get(f"{self.host}/api/tags")
                r.raise_for_status()
                models = [m["name"] for m in r.json().get("models", [])]
                return any(self.model in m for m in models)
        except Exception:
            return False
