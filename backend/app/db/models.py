import enum
from sqlalchemy import (
    Column,
    Integer,
    String,
    DateTime,
    Text,
    ForeignKey,
    Enum as SQLEnum,
    Boolean
)
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from app.db.session import Base

# Enum for the status of a scan
class ScanStatus(enum.Enum):
    STARTED = "STARTED"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"

# Enum for the user-selectable scan profile/policy
class ScanProfile(enum.Enum):
    FULL = "full"
    PASSIVE = "passive"
    INJECTION_ONLY = "injection_only"

# Enum for the severity level of a discovered vulnerability
class VulnerabilitySeverity(enum.Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


class Target(Base):
    """
    Represents a target application to be scanned, including its configuration.
    """
    __tablename__ = "targets"

    id = Column(Integer, primary_key=True, index=True)
    url = Column(String, unique=True, index=True, nullable=False)
    verify_ssl = Column(Boolean, nullable=False, default=True)
    
    # Fields for authenticated scanning
    auth_method = Column(String, nullable=True)  # e.g., "cookie", "bearer"
    auth_credentials = Column(Text, nullable=True) # JSON string with credential details

    # Relationship to associated scans
    # If a Target is deleted, all its associated Scans will also be deleted.
    scans = relationship("Scan", back_populates="target", cascade="all, delete-orphan")


class Scan(Base):
    """
    Represents a single scan instance against a target.
    """
    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, index=True)
    status = Column(SQLEnum(ScanStatus), nullable=False, default=ScanStatus.STARTED)
    # THIS IS THE CORRECTED LINE:
    profile = Column(SQLEnum(ScanProfile, values_callable=lambda obj: [e.value for e in obj]), nullable=False, default=ScanProfile.FULL) # Scan policy
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    completed_at = Column(DateTime(timezone=True), nullable=True)
    
    # Foreign key to link this scan to a specific target
    target_id = Column(Integer, ForeignKey("targets.id"), nullable=False)

    # Relationships
    target = relationship("Target", back_populates="scans")
    vulnerabilities = relationship("Vulnerability", back_populates="scan", cascade="all, delete-orphan")


class Vulnerability(Base):
    """
    Represents a single vulnerability finding discovered during a scan.
    """
    __tablename__ = "vulnerabilities"

    id = Column(Integer, primary_key=True, index=True)
    type = Column(String, index=True, nullable=False)
    severity = Column(SQLEnum(VulnerabilitySeverity), nullable=False)
    url = Column(String, nullable=False)
    payload = Column(Text, nullable=True)
    evidence = Column(Text, nullable=True)
    poc = Column(Text, nullable=True)  # Proof-of-Concept command

    # Foreign key to link this finding to a specific scan
    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=False)
    
    # Relationship
    scan = relationship("Scan", back_populates="vulnerabilities")
