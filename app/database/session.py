from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import settings
from app.models.scan import Base

kw = {"connect_args": {"check_same_thread": False}}
if ":memory:" in settings.database_url:
    kw["poolclass"] = StaticPool
engine = create_engine(settings.database_url, **kw)
SessionLocal = sessionmaker(bind=engine, autoflush=False)


def init_db():
    Base.metadata.create_all(engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
