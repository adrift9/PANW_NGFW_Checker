from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_password: str = ""
    mock_ssh: bool = False
    database_path: str = str(Path("data") / "paloalto.db")
    session_ttl_seconds: int = 8 * 60 * 60
    max_config_upload_mb: int = 20


settings = Settings()
