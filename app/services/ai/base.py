from abc import ABC, abstractmethod
from typing import Optional, Dict, Any

class AIProvider(ABC):
    """Base interface every AI backend must implement."""

    @abstractmethod
    def generate(self, prompt: str, system: Optional[str] = None, **kwargs) -> str:
        """Return a plain-text completion."""
        raise NotImplementedError

    @abstractmethod
    def is_available(self) -> bool:
        """Return True if the provider can be reached right now."""
        raise NotImplementedError

    def name(self) -> str:
        return self.__class__.__name__
