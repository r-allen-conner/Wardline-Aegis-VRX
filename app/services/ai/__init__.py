"""Pluggable AI provider abstraction.
Users can configure any backend (Ollama, OpenAI, Anthropic, Grok, etc.).
"""
from .base import AIProvider
from .factory import get_ai_provider

__all__ = ["AIProvider", "get_ai_provider"]
