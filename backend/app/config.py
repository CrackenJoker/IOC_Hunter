import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]
DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql+psycopg://ioc_user:change_this_local_password@localhost:5432/ioc_hunter",
)
APP_ENV = os.getenv("APP_ENV", "development")
