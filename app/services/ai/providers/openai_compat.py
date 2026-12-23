import httpx
from typing import Optional
from ..base import AIProvider

class OpenAICompatibleProvider(AIProvider):
    """Works with any OpenAI-compatible endpoint (OpenAI, Grok, local vLLM, etc.)."""

    def __init__(self, base_url: str, api_key: str, model: str):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model

    def generate(self, prompt: str, system: Optional[str] = None, **kwargs) -> str:
        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": kwargs.get("temperature", 0.3),
        }
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        # OpenRouter recommends these extra headers
        if "openrouter.ai" in self.base_url:
            headers["HTTP-Referer"] = "https://wardline.local"
            headers["X-Title"] = "Wardline Aegis VRX"
        try:
            with httpx.Client(timeout=90.0) as client:
                r = client.post(f"{self.base_url}/chat/completions", json=payload, headers=headers)
                if r.status_code == 404:
                    return f"[AI error: 404 - check model name. Response: {r.text[:200]}]"
                r.raise_for_status()
                data = r.json()
                return data["choices"][0]["message"]["content"].strip()
        except Exception as e:
            return f"[AI error: {e}]"

    def is_available(self) -> bool:
        try:
            with httpx.Client(timeout=5.0) as client:
                r = client.get(f"{self.base_url}/models", headers={"Authorization": f"Bearer {self.api_key}"} if self.api_key else {})
                return r.status_code == 200
        except Exception:
            return False
