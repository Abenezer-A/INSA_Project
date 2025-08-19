# New import
from pydantic_settings import BaseSettings
from pydantic import AnyUrl

class Settings(BaseSettings):
    """
    Manages application settings loaded from environment variables.
    """
    PROJECT_NAME: str = "Awavs Vulnerability Scanner"
    API_V1_STR: str = "/api/v1"

    # Database configuration
    DATABASE_URL: AnyUrl

    # Redis configuration for background jobs (RQ)
    REDIS_URL: AnyUrl

    # OOB Service URL, now configurable via .env file
    OOB_SERVICE_URL: AnyUrl = "http://oob-service:8080" # <-- ADDED

    class Config:
        case_sensitive = True
        env_file = ".env"

settings = Settings()
