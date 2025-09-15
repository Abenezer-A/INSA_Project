import enum
import json
from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import AnyUrl, BaseModel, field_validator, ConfigDict

# --- Enums for API validation, mirroring models.py ---
class ScanProfile(str, enum.Enum):
    FULL = "FULL"
    FAST = "FAST"
    HEADERS_ONLY = "HEADERS_ONLY"

class ScanStatus(str, enum.Enum):
    STARTED = "STARTED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"

class VulnerabilitySeverity(str, enum.Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

# --- Authentication Schema ---
class AuthDetails(BaseModel):
    method: str
    credentials: Dict[str, str]

# --- Base Schemas ---
class Vulnerability(BaseModel):
    id: int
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

# --- Scan Schemas ---
class Scan(BaseModel):
    id: int
    status: ScanStatus
    profile: ScanProfile
    target: TargetInScan
    created_at: datetime
    completed_at: Optional[datetime] = None
    vulnerabilities: List[Vulnerability] = []
    # This field will now be included in the API response for the site tree feature.
    discovered_assets: Optional[Dict[str, Any]] = None
    model_config = ConfigDict(from_attributes=True)
    
class ScanCreate(BaseModel):
    url: AnyUrl
    profile: ScanProfile
    auth: Optional[AuthDetails] = None

# --- Target Schemas ---
class TargetBase(BaseModel):
    url: AnyUrl
    verify_ssl: bool = True
    auth_method: Optional[str] = None
    auth_credentials: Optional[Dict[str, Any]] = None

class TargetCreate(TargetBase):
    pass

class Target(TargetBase):
    id: int
    scans: List[Scan] = []

    # This validator is crucial. It converts the JSON string from the database
    # back into a Python dictionary for the API response.
    @field_validator('auth_credentials', mode='before')
    def creds_str_to_json(cls, v):
        if isinstance(v, str):
            try:
                return json.loads(v)
            except json.JSONDecodeError:
                return None
        return v
    
    model_config = ConfigDict(from_attributes=True)