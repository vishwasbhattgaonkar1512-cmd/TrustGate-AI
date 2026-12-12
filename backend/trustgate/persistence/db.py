"""PostgreSQL connection configuration foundation (no tables created in A01)."""

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from trustgate.core.config import get_settings


def create_db_engine(database_url: str | None = None) -> Engine | None:
    """Create a SQLAlchemy engine when DATABASE_URL is configured."""
    url = database_url if database_url is not None else get_settings().database_url
    if not url:
        return None
    return create_engine(url, pool_pre_ping=True, future=True)


def create_session_factory(engine: Engine | None) -> sessionmaker[Session] | None:
    """Create a SQLAlchemy session factory for a configured engine."""
    if engine is None:
        return None
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
