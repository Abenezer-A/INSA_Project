from pydantic_settings import BaseSettings
from pydantic import AnyUrl, SecretStr

class Settings(BaseSettings):
    """
    Manages application settings loaded from environment variables.
    """
    PROJECT_NAME: str = "Awavs Vulnerability Scanner"
    API_V1_STR: str = "/api/v1"

    # --- JWT Authentication Settings ---
    # You MUST set this in your .env file.
    # Generate a secure key with: openssl rand -hex 32
    SECRET_KEY: SecretStr
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24 # Token is valid for 24 hours

    # --- Database Configuration ---
    # Example: DATABASE_URL=postgresql://user:password@db:5432/awavsdb
    DATABASE_URL: AnyUrl

    # --- Redis Configuration ---
    # Example: REDIS_URL=redis://redis:6379/0
    REDIS_URL: AnyUrl

    # --- Out-of-Band (OOB) Service URL ---
    # This usually points to the internal Docker service name.
    OOB_SERVICE_URL: AnyUrl = "http://oob-service:8080"

    # --- Google Gemini API Key ---
    # Your API key for AI-powered analysis.
    GOOGLE_API_KEY: SecretStr

    class Config:
        # Pydantic settings configuration
        case_sensitive = True
        env_file = ".env"

# Create a single, importable instance of the settings
settings = Settings()