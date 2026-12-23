import os
from .base import AIProvider
from .providers.ollama import OllamaProvider
from .providers.openai_compat import OpenAICompatibleProvider

def get_ai_provider() -> AIProvider:
    """Return the configured AI provider.
    Priority: AI_PROVIDER env var, then fall back to Ollama.
    """
    provider = os.getenv("AI_PROVIDER", "ollama").lower()

    if provider == "ollama":
        return OllamaProvider(
            base_url=os.getenv("OLLAMA_BASE_URL", "http://localhost:11434"),
            model=os.getenv("OLLAMA_MODEL", "llama3.1"),
        )
    elif provider in ("openai", "grok", "anthropic", "openai_compat", "openrouter"):
        return OpenAICompatibleProvider(
            base_url=os.getenv("AI_BASE_URL", "https://openrouter.ai/api/v1" if os.getenv("AI_PROVIDER") == "openrouter" else "https://api.openai.com/v1"),
            api_key=os.getenv("AI_API_KEY", ""),
            model=os.getenv("AI_MODEL", "gpt-4o-mini"),
        )
    else:
        # Safe fallback
        return OllamaProvider()
