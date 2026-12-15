from pydantic_settings import BaseSettings
from functools import lru_cache


class Settings(BaseSettings):
    database_url: str = "sqlite:///./data/aegis.db"
    secret_key: str = "change-me-to-a-long-random-string-in-production"
    debug: bool = False

    class Config:
        env_file = ".env"


@lru_cache
def get_settings():
    return Settings()
