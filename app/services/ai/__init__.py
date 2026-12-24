"""Pluggable AI provider abstraction.
Users can configure any backend (Ollama, OpenAI, Anthropic, Grok, etc.).
"""
from .base import AIProvider
from .factory import get_ai_provider
from .writeups import generate_technical_writeup, generate_risk_justification

__all__ = [
    "AIProvider",
    "get_ai_provider",
    "generate_technical_writeup",
    "generate_risk_justification",
]
