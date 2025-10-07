import enum
import json
from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import AnyUrl, BaseModel, field_validator, ConfigDict, EmailStr, Field

# --- User Schemas ---
class UserBase(BaseModel):
    email: EmailStr

class UserCreate(UserBase):
    password: str = Field(..., min_length=8, max_length=72)

class User(UserBase):
    id: int
    model_config = ConfigDict(from_attributes=True)

# --- Token Schemas ---
class Token(BaseModel):
    access_token: str
    token_type: str

class TokenData(BaseModel):
    email: Optional[EmailStr] = None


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
    CANCELLED = "CANCELLED"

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

# --- Highly granular list of selectable scan types ---
class ScanType(str, enum.Enum):
    # Discovery
    SUBDOMAIN_SCAN = "SUBDOMAIN_SCAN"
    USERNAME_ENUMERATION = "USERNAME_ENUMERATION"
    
    # Lightweight Analysis
    HEADER_ANALYSIS = "HEADER_ANALYSIS"

    # SQL Injection (SQLmap)
    SQLI_ERROR_BASED = "SQLI_ERROR_BASED"
    SQLI_BLIND_BASED = "SQLI_BLIND_BASED"
    SQLI_TIME_BASED = "SQLI_TIME_BASED"
    SQLI_AUTH_BYPASS = "SQLI_AUTH_BYPASS"
    
    # Cross-Site Scripting (Dalfox)
    XSS_REFLECTED = "XSS_REFLECTED"
    XSS_STORED = "XSS_STORED"
    XSS_DOM = "XSS_DOM"
    
    # Broad Scans (Nuclei)
    NUCLEI_CVE = "NUCLEI_CVE"
    NUCLEI_SSRF = "NUCLEI_SSRF"
    NUCLEI_MISCONFIGURATION = "NUCLEI_MISCONFIGURATION"
    NUCLEI_SSTI = "NUCLEI_SSTI"
    NUCLEI_CMD_INJECTION = "NUCLEI_CMD_INJECTION"
    NUCLEI_EXPOSED_PANELS = "NUCLEI_EXPOSED_PANELS"
    
    # Business Logic & Access Control (Custom Checks)
    BOLA_IDOR = "BOLA_IDOR"
    MASS_ASSIGNMENT = "MASS_ASSIGNMENT"
    PATH_TRAVERSAL = "PATH_TRAVERSAL"
    INSECURE_FILE_UPLOAD = "INSECURE_FILE_UPLOAD"
    
    # Sensitive Data Exposure (Custom Checks)
    WEAK_JWT_SECRET = "WEAK_JWT_SECRET"
    JS_SECRETS_SCAN = "JS_SECRETS_SCAN"
    JS_ANALYSIS_DOM_XSS = "JS_ANALYSIS_DOM_XSS"


# --- Base Schemas ---
class AttackPath(BaseModel):
    id: int
    title: str
    description: str
    severity: VulnerabilitySeverity
    model_config = ConfigDict(from_attributes=True)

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
    discovered_assets: Optional[Dict[str, Any]] = None
    current_activity: Optional[str] = None
    technologies: Optional[List[str]] = None
    scan_types: Optional[List[ScanType]] = None
    attack_paths: List[AttackPath] = []
    activity_log: Optional[List[Dict[str, Any]]] = None
    user_id: int

    model_config = ConfigDict(from_attributes=True)
    
class ScanCreate(BaseModel):
    url: AnyUrl
    scan_types: List[ScanType]
    auth: Optional[AuthDetails] = None

class ScanBulkCreate(BaseModel):
    urls: List[AnyUrl]
    scan_types: List[ScanType]
    auth: Optional[AuthDetails] = None

class ScanBulkResponse(BaseModel):
    message: str
    successful: int
    failed: int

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

    @field_validator('auth_credentials', mode='before')
    def creds_str_to_json(cls, v):
        if isinstance(v, str):
            try:
                return json.loads(v)
            except json.JSONDecodeError:
                return None
        return v
    
    model_config = ConfigDict(from_attributes=True)