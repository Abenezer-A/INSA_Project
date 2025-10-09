import enum
from sqlalchemy import (
    Column, Integer, String, DateTime, Text, ForeignKey, Enum as SQLEnum, Boolean, JSON
)
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from app.db.session import Base

class ScanStatus(enum.Enum):
    STARTED = "STARTED"; RUNNING = "RUNNING"; COMPLETED = "COMPLETED"; FAILED = "FAILED"; CANCELLED = "CANCELLED"
class ScanProfile(enum.Enum):
    FULL = "FULL"; FAST = "FAST"; HEADERS_ONLY = "HEADERS_ONLY"
class VulnerabilitySeverity(enum.Enum):
    INFO = "INFO"; LOW = "LOW"; MEDIUM = "MEDIUM"; HIGH = "HIGH"; CRITICAL = "CRITICAL"

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    scans = relationship("Scan", back_populates="owner", cascade="all, delete-orphan")

class Target(Base):
    __tablename__ = "targets"
    id = Column(Integer, primary_key=True, index=True)
    url = Column(String, unique=True, index=True, nullable=False)
    verify_ssl = Column(Boolean, nullable=False, default=True)
    auth_method = Column(String, nullable=True)
    auth_credentials = Column(Text, nullable=True)
    scans = relationship("Scan", back_populates="target", cascade="all, delete-orphan")

class Scan(Base):
    __tablename__ = "scans"
    id = Column(Integer, primary_key=True, index=True)
    status = Column(SQLEnum(ScanStatus), nullable=False, default=ScanStatus.STARTED)
    profile = Column(SQLEnum(ScanProfile, name="scan_profile_enum"), nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    completed_at = Column(DateTime(timezone=True), nullable=True)
    target_id = Column(Integer, ForeignKey("targets.id"), nullable=False)
    target = relationship("Target", back_populates="scans")
    vulnerabilities = relationship("Vulnerability", back_populates="scan", cascade="all, delete-orphan")
    discovered_assets = Column(JSON, nullable=True)
    current_activity = Column(String, nullable=True, default="Initializing...")
    technologies = Column(JSON, nullable=True)
    scan_types = Column(JSON, nullable=True)
    attack_paths = relationship("AttackPath", back_populates="scan", cascade="all, delete-orphan")
    activity_log = Column(JSON, nullable=True)
    # --- NEW: Link to User ---
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    owner = relationship("User", back_populates="scans")

class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    id = Column(Integer, primary_key=True, index=True)
    type = Column(String, index=True, nullable=False)
    severity = Column(SQLEnum(VulnerabilitySeverity, name="vulnerability_severity_enum"), nullable=False)
    url = Column(String, nullable=False)
    payload = Column(Text, nullable=True)
    evidence = Column(Text, nullable=True)
    poc = Column(Text, nullable=True)
    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=False)
    scan = relationship("Scan", back_populates="vulnerabilities")

class AttackPath(Base):
    __tablename__ = "attack_paths"
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String, nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(SQLEnum(VulnerabilitySeverity, name="attack_path_severity_enum"), nullable=False)
    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=False)
    scan = relationship("Scan", back_populates="attack_paths")