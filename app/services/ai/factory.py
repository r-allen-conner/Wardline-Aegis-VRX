import os
import json
from pathlib import Path
from .base import AIProvider
from .providers.ollama import OllamaProvider
from .providers.openai_compat import OpenAICompatibleProvider

CONFIG_PATH = Path("data/ai_config.json")

def _load_config():
    if CONFIG_PATH.exists():
        try:
            return json.loads(CONFIG_PATH.read_text())
        except Exception:
            pass
    return {}

def get_ai_provider() -> AIProvider:
    cfg = _load_config()
    provider = cfg.get("provider") or os.getenv("AI_PROVIDER", "ollama")
    provider = provider.lower()

    if provider == "ollama":
        return OllamaProvider(
            base_url=cfg.get("base_url") or os.getenv("OLLAMA_BASE_URL", "http://localhost:11434"),
            model=cfg.get("model") or os.getenv("OLLAMA_MODEL", "llama3.1"),
        )
    else:
        # OpenAI-compatible (OpenAI, OpenRouter, Grok, etc.)
        return OpenAICompatibleProvider(
            base_url=cfg.get("base_url") or os.getenv("AI_BASE_URL", "https://openrouter.ai/api/v1"),
            api_key=cfg.get("api_key") or os.getenv("AI_API_KEY", ""),
            model=cfg.get("model") or os.getenv("AI_MODEL", "openai/gpt-4o-mini"),
        )

def save_ai_config(provider: str, base_url: str = "", model: str = "", api_key: str = ""):
    CONFIG_PATH.parent.mkdir(exist_ok=True)
    data = {"provider": provider, "base_url": base_url, "model": model, "api_key": api_key}
    CONFIG_PATH.write_text(json.dumps(data, indent=2))
