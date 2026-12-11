"""Application settings, validated at startup."""

from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

VERSION = "0.1.0"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SCAN_", env_file=".env", extra="ignore")

    env: str = "development"
    api_host: str = "127.0.0.1"
    api_port: int = Field(8000, ge=1, le=65535)
    database_url: str = "sqlite:///./scan.db"
    workspace: Path = Path("~/scan-workspace")
    max_file_size_bytes: int = Field(1_048_576, ge=1)
    max_files: int = Field(20_000, ge=1)
    max_scan_seconds: int = Field(300, ge=1, le=3600)
    large_file_bytes: int = Field(512_000, ge=1)
    cors_origins: str = "http://localhost:3000"
    # Semgrep ruleset. "p/default" is fetched from the Semgrep registry (rules only; no source
    # code is uploaded). Set to a local rules file/dir path for fully offline use.
    semgrep_config: str = "p/default"

    @field_validator("workspace")
    @classmethod
    def _expand_workspace(cls, v: Path) -> Path:
        return v.expanduser().resolve()

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
