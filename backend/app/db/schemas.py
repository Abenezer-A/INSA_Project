import enum
import json
from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import AnyUrl, BaseModel, validator, ConfigDict

# Enum for the user-selectable scan profile/policy, for use in API schemas
class ScanProfile(str, enum.Enum):
    FULL = "full"
    PASSIVE = "passive"
    INJECTION_ONLY = "injection_only"


# --- Vulnerability Schemas ---

class VulnerabilityBase(BaseModel):
    """Base schema for vulnerability data."""
    type: str
    severity: str
    url: AnyUrl
    evidence: Optional[str] = None
    poc: Optional[str] = None  # Proof-of-Concept command

class Vulnerability(VulnerabilityBase):
    """Schema for reading a vulnerability from the database."""
    id: int
    scan_id: int
    
    model_config = ConfigDict(from_attributes=True)


# --- Target Schemas for Nesting ---

class TargetBase(BaseModel):
    """Base schema for target data, used for creation."""
    url: AnyUrl
    verify_ssl: bool = True
    auth_method: Optional[str] = None
    auth_credentials: Optional[Dict[str, Any]] = None

class TargetInScan(TargetBase):
    """A simplified Target schema for nesting within a Scan response."""
    id: int
    
    # ADD THIS VALIDATOR TO FIX THE ERROR
    @validator('auth_credentials', pre=True, allow_reuse=True)
    def anystyle_to_dict(cls, v):
        if isinstance(v, str):
            try:
                return json.loads(v)
            except json.JSONDecodeError:
                return None
        return v
    
    model_config = ConfigDict(from_attributes=True)


# --- Scan Schemas ---

class ScanBase(BaseModel):
    """Base schema for scan data, used for creation."""
    target_id: int
    profile: ScanProfile = ScanProfile.FULL # Default to a full scan

class ScanCreate(ScanBase):
    """Schema for creating a new scan."""
    pass

class Scan(ScanBase):
    """Schema for reading a scan from the database, including its results."""
    id: int
    status: str
    target: TargetInScan  # Include the nested target
    created_at: datetime
    completed_at: Optional[datetime]
    vulnerabilities: List[Vulnerability] = []

    model_config = ConfigDict(from_attributes=True)


# --- Full Target Schema ---

class TargetCreate(TargetBase):
    """Schema for creating a new target."""
    pass

class Target(TargetBase):
    """Schema for reading a target from the database."""
    id: int
    scans: List[Scan] = []

    @validator('auth_credentials', pre=True, allow_reuse=True)
    def anystyle_to_dict(cls, v):
        """
        When reading a Target from the database, the 'auth_credentials' field
        is a JSON string. This validator safely parses it into a Python dictionary.
        """
        if isinstance(v, str):
            try:
                return json.loads(v)
            except json.JSONDecodeError:
                # If parsing fails, return None or handle the error appropriately
                return None
        return v

    model_config = ConfigDict(from_attributes=True)