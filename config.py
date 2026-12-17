"""Centralized configuration for PHISHGUARD AI."""

import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"

# Load environment variables from .env if present (never commit .env)
load_dotenv(BASE_DIR / ".env")


class BaseConfig:
    """Base configuration shared across environments."""

    APP_NAME = "PHISHGUARD AI"
    APP_VERSION = "0.1.0-init"

    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-only-change-in-production")

    # SQLite stored in instance/ by default
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", f"sqlite:///{(INSTANCE_DIR / 'phishguard.db').as_posix()}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Local ML artifact directories (no external prediction APIs permitted)
    MODEL_DIR = Path(os.environ.get("MODEL_DIR", BASE_DIR / "models" / "trained"))
    MODEL_METADATA_DIR = Path(
        os.environ.get("MODEL_METADATA_DIR", BASE_DIR / "models" / "metadata")
    )

    LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO")


class DevelopmentConfig(BaseConfig):
    """Local development configuration."""

    DEBUG = True
    TESTING = False


class TestingConfig(BaseConfig):
    """Automated testing configuration using an isolated in-memory SQLite DB."""

    DEBUG = False
    TESTING = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"


class ProductionConfig(BaseConfig):
    """Production configuration requiring explicit environment secrets."""

    DEBUG = False
    TESTING = False


CONFIG_MAP = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}


def get_config(config_name: str | None = None) -> type[BaseConfig]:
    """Return the configuration class for the requested environment name."""
    env_name = (config_name or os.environ.get("FLASK_ENV") or "development").lower()
    return CONFIG_MAP.get(env_name, DevelopmentConfig)
