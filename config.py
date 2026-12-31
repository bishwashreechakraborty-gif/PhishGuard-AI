"""Centralized configuration for PHISHGUARD AI."""

import os
from datetime import timedelta
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"

# Load environment variables from .env if present (never commit .env)
load_dotenv(BASE_DIR / ".env")

DEV_DEFAULT_SECRET_KEY = "dev-only-change-in-production"


class BaseConfig:
    """Base configuration shared across environments."""

    APP_NAME = "PHISHGUARD AI"
    APP_VERSION = "0.2.0-backend"
    ENV_NAME = "base"

    SECRET_KEY = os.environ.get("SECRET_KEY", DEV_DEFAULT_SECRET_KEY)

    # SQLite stored in instance/ by default
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", f"sqlite:///{(INSTANCE_DIR / 'phishguard.db').as_posix()}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {"pool_pre_ping": True}

    # Session, remember-me cookie & CSRF security baseline
    SESSION_COOKIE_NAME = "pg_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SAMESITE = "Lax"
    REMEMBER_COOKIE_DURATION = timedelta(days=7)
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600
    WTF_CSRF_HEADERS = ["X-CSRFToken", "X-CSRF-Token"]

    # Bulk CSV upload safety limits (Day 21)
    BULK_MAX_FILE_BYTES = int(os.environ.get("BULK_MAX_FILE_BYTES", 1 * 1024 * 1024))
    BULK_MAX_ROWS = int(os.environ.get("BULK_MAX_ROWS", 500))
    MAX_CONTENT_LENGTH = int(os.environ.get("MAX_CONTENT_LENGTH", 2 * 1024 * 1024))

    # Local ML artifact directories (no external prediction APIs permitted)
    MODEL_DIR = Path(os.environ.get("MODEL_DIR", BASE_DIR / "models" / "trained"))
    MODEL_METADATA_DIR = Path(
        os.environ.get("MODEL_METADATA_DIR", BASE_DIR / "models" / "metadata")
    )
    MODEL_REGISTRY_PATH = Path(
        os.environ.get("MODEL_REGISTRY_PATH", BASE_DIR / "ml" / "model_metadata.json")
    )

    LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO")


class DevelopmentConfig(BaseConfig):
    """Local development configuration."""

    ENV_NAME = "development"
    DEBUG = True
    TESTING = False
    SESSION_COOKIE_SECURE = False


class TestingConfig(BaseConfig):
    """Automated testing configuration using an isolated in-memory SQLite DB."""

    ENV_NAME = "testing"
    DEBUG = False
    TESTING = True
    WTF_CSRF_ENABLED = False
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    MODEL_DIR = INSTANCE_DIR / "testing_models_empty"
    MODEL_METADATA_DIR = INSTANCE_DIR / "testing_metadata_empty"
    MODEL_REGISTRY_PATH = INSTANCE_DIR / "testing_model_metadata_missing.json"
    SESSION_COOKIE_SECURE = False


class ProductionConfig(BaseConfig):
    """Production configuration with hardened runtime and cookie defaults."""

    ENV_NAME = "production"
    DEBUG = False
    TESTING = False
    PREFERRED_URL_SCHEME = "https"
    SESSION_COOKIE_SECURE = (
        os.environ.get("SESSION_COOKIE_SECURE", "true").lower() == "true"
    )
    REMEMBER_COOKIE_SECURE = SESSION_COOKIE_SECURE


CONFIG_MAP = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}


def get_config(config_name: str | None = None) -> type[BaseConfig]:
    """Return the configuration class for the requested environment name."""
    env_name = (config_name or os.environ.get("FLASK_ENV") or "development").lower()
    return CONFIG_MAP.get(env_name, DevelopmentConfig)
