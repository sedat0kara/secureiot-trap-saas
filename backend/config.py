"""
config.py — Pydantic Settings for SecureIoT SaaS
Reads from environment variables / .env file automatically.
"""
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # Database
    database_url: str = "postgresql+asyncpg://secureiot:password@localhost:5432/secureiot"

    # Redis
    redis_url: str = "redis://:password@localhost:6379/0"

    # JWT
    jwt_secret:                    str = "changeme"
    jwt_algorithm:                 str = "HS256"
    access_token_expire_minutes:   int = 60
    refresh_token_expire_days:     int = 30

    # Honeypot
    honeypot_secret: str = "changeme"

    # App
    environment:      str = "development"
    allowed_origins:  str = "http://localhost"
    
    # Stripe
    stripe_secret_key:     str = "sk_test_mock"
    stripe_webhook_secret: str = "whsec_mock"


    @property
    def origins_list(self) -> list[str]:
        return [o.strip() for o in self.allowed_origins.split(",")]

settings = Settings()
