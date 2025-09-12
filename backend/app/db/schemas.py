import enum
import json
from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import AnyUrl, BaseModel, validator, ConfigDict

# --- Enums for API validation, mirroring models.py ---
class ScanProfile(str, enum.Enum):
    FULL = "FULL"
    FAST = "FAST"
    HEADERS_ONLY = "HEADERS_ONLY"

class VulnerabilitySeverity(str, enum.Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

# --- Schemas using the strict Enums ---
class Vulnerability(BaseModel):
    type: str
    severity: VulnerabilitySeverity
    url: str
    payload: Optional[str] = None
    evidence: Optional[str] = None
    poc: Optional[str] = None
    model_config = ConfigDict(from_attributes=True)

class TargetInScan(BaseModel):
    id: int
    url: AnyUrl
    model_config = ConfigDict(from_attributes=True)

class ScanCreate(BaseModel):
    url: AnyUrl
    profile: ScanProfile

class Scan(BaseModel):
    id: int
    status: str
    profile: ScanProfile
    target: TargetInScan
    created_at: datetime
    completed_at: Optional[datetime] = None
    vulnerabilities: List[Vulnerability] = []
    model_config = ConfigDict(from_attributes=True)