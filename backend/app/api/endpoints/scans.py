import asyncio
from typing import List
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks, status
from sqlalchemy.orm import Session, joinedload

# Local application imports
from app.db import models, schemas
from app.db.session import get_db
from app.services import scanner_orchestrator

# Create a new router for all scan-related API endpoints
router = APIRouter()

def run_scan_in_background(scan_id: int, target_url: str):
    """Wrapper to run the async scan orchestrator in a new event loop."""
    asyncio.run(scanner_orchestrator.run_full_scan(scan_id, target_url))

@router.post("/", response_model=schemas.Scan, status_code=status.HTTP_202_ACCEPTED)
def create_scan(scan: schemas.ScanCreate, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    """
    Initiate a new vulnerability scan for a given target ID and scan profile.

    - **target_id**: The ID of the target to scan.
    - **profile**: The scan policy to use ("full", "passive", or "injection_only").
    - This endpoint returns immediately and schedules the scan to run in the background.
    """
    db_target = db.query(models.Target).filter(models.Target.id == scan.target_id).first()
    if not db_target:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Target with ID {scan.target_id} not found."
        )

    # Create a record for the scan in the database, now including the profile
    db_scan = models.Scan(
        target_id=db_target.id,
        status=models.ScanStatus.STARTED,
        profile=scan.profile.value
    )
    db.add(db_scan)
    db.commit()
    db.refresh(db_scan)

    # Use the wrapper to run our async function in the background
    background_tasks.add_task(run_scan_in_background, scan_id=db_scan.id, target_url=db_target.url)
    
    # Return the newly created scan object
    return db_scan


@router.get("/", response_model=List[schemas.Scan])
def read_scans(skip: int = 0, limit: int = 100, db: Session = Depends(get_db)):
    """
    Retrieve a list of all scan records, with pagination.
    Returns the most recent scans first.
    """
    scans = db.query(models.Scan).order_by(models.Scan.created_at.desc()).offset(skip).limit(limit).all()
    return scans


@router.get("/{scan_id}", response_model=schemas.Scan)
def read_scan(scan_id: int, db: Session = Depends(get_db)):
    """
    Retrieve details and results for a specific scan by its ID.
    """
    # Eagerly load both vulnerabilities AND the target relationship
    db_scan = db.query(models.Scan).options(
        joinedload(models.Scan.vulnerabilities),
        joinedload(models.Scan.target)
    ).filter(models.Scan.id == scan_id).first()
    
    if db_scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    
    return db_scan


@router.get("/{scan_id}/report", status_code=status.HTTP_200_OK)
def get_scan_report(scan_id: int, db: Session = Depends(get_db)):
    """
    Generates and returns a detailed, shareable JSON report for a completed scan.
    """
    # Use joinedload to eagerly fetch all related data in one efficient query
    db_scan = db.query(models.Scan).options(
        joinedload(models.Scan.target),
        joinedload(models.Scan.vulnerabilities)
    ).filter(models.Scan.id == scan_id).first()

    if db_scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

    # Structure the report for clarity and ease of use
    report = {
        "scan_summary": {
            "scan_id": db_scan.id,
            "target_url": db_scan.target.url,
            "scan_profile": db_scan.profile.name,
            "status": db_scan.status.name,
            "started_at": db_scan.created_at,
            "completed_at": db_scan.completed_at,
            "total_vulnerabilities": len(db_scan.vulnerabilities)
        },
        # Sort vulnerabilities by severity for prioritization
        "vulnerabilities": [
            {
                "type": v.type,
                "severity": v.severity.name,
                "url": v.url,
                "payload": v.payload,
                "evidence": v.evidence,
                "poc": v.poc
            } for v in sorted(db_scan.vulnerabilities, key=lambda x: x.severity.value)
        ]
    }
    return report