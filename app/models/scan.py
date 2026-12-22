from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, Column, DateTime, Float, Integer, String
from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    pass


class Scan(Base):
    __tablename__ = "scans"
    id = Column(Integer, primary_key=True, autoincrement=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    scan_type = Column(String(16), index=True)
    target = Column(String(512))
    prediction = Column(String(48))
    risk_score = Column(Integer)
    risk_level = Column(String(16), index=True)
    confidence = Column(Float, nullable=True)
    is_demo = Column(Boolean, default=False)
    explanation = Column(JSON, nullable=True)
    payload = Column(JSON)


class Feedback(Base):
    __tablename__ = "feedback"
    id = Column(Integer, primary_key=True, autoincrement=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    scan_type = Column(String(16))
    risk_score = Column(Integer)
    risk_level = Column(String(16))
    user_answer = Column(String(8))
    actual = Column(String(8), nullable=True)
    domain = Column(String(100), nullable=True)
