from sqlalchemy import create_engine, text
from .config import DATABASE_URL

engine = create_engine(DATABASE_URL, pool_pre_ping=True, future=True)

def fetch_all(query: str, params: dict | None = None):
    with engine.connect() as conn:
        return [dict(row._mapping) for row in conn.execute(text(query), params or {}).fetchall()]

def fetch_one(query: str, params: dict | None = None):
    with engine.connect() as conn:
        row = conn.execute(text(query), params or {}).fetchone()
        return dict(row._mapping) if row else None

def execute(query: str, params: dict | None = None):
    with engine.begin() as conn:
        result = conn.execute(text(query), params or {})
        return result.rowcount
