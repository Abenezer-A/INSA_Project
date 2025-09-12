import asyncio
import socket
import ipaddress
from typing import List
from urllib.parse import urlparse
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks, status
from sqlalchemy.orm import Session, joinedload
from fastapi.responses import Response

from app.db import models, schemas
from app.db.session import get_db
from app.services import scanner_orchestrator, report_generator

# Initialize the router for this endpoint
router = APIRouter()

def validate_target_url(url: str):
    """
    Resolves the URL's hostname to an IP address and checks if it is a public IP.
    This is a critical security measure to prevent Server-Side Request Forgery (SSRF)
    attacks where a user could make the scanner attack internal network resources.
    Raises HTTPException if the URL is invalid or points to a private/reserved network.
    """
    try:
        hostname = urlparse(url).hostname
        if not hostname:
            raise ValueError("Hostname could not be parsed from URL.")
        
        # Resolve hostname to IP address
        ip_addr = socket.gethostbyname(hostname)
        ip = ipaddress.ip_address(ip_addr)
        
        # Check if the IP is private, reserved, or loopback
        if ip.is_private or ip.is_reserved or ip.is_loopback:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Scanning private or reserved IP addresses ({ip_addr}) is not allowed."
            )
    except socket.gaierror:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Could not resolve hostname: {hostname}"
        )
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )

def run_scan_in_background(scan_id: int, target_url: str):
    """
    A wrapper function to run the asynchronous scanner orchestrator in a
    synchronous background task context.
    """
    asyncio.run(scanner_orchestrator.run_full_scan(scan_id, target_url))

@router.post("/", response_model=schemas.Scan, status_code=status.HTTP_202_ACCEPTED)
def create_scan(scan_req: schemas.ScanCreate, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    """
    Creates a new scan. It immediately returns an 'ACCEPTED' response and
    runs the actual scan in the background.
    """
    target_url_str = str(scan_req.url)
    
    # First, validate the target URL to ensure it's safe to scan
    validate_target_url(target_url_str)

    # Find the target in the database or create it if it doesn't exist.
    db_target = db.query(models.Target).filter(models.Target.url == target_url_str).first()
    if not db_target:
        db_target = models.Target(url=target_url_str)
        db.add(db_target)
        db.commit()
        db.refresh(db_target)

    # Create the new scan record in the database
    profile_enum_member = models.ScanProfile[scan_req.profile.value]
    db_scan = models.Scan(
        target_id=db_target.id,
        status=models.ScanStatus.STARTED,
        profile=profile_enum_member
    )
    db.add(db_scan)
    db.commit()
    db.refresh(db_scan)
    
    # Add the long-running scan task to the background queue
    background_tasks.add_task(run_scan_in_background, scan_id=db_scan.id, target_url=db_target.url)
    
    return db_scan

@router.get("/", response_model=List[schemas.Scan])
def read_scans(skip: int = 0, limit: int = 100, db: Session = Depends(get_db)):
    """
    Retrieves a list of all scans, ordered by the most recent.
    Uses `joinedload` to efficiently fetch related target and vulnerability data,
    preventing the N+1 query problem.
    """
    scans = db.query(models.Scan).options(
        joinedload(models.Scan.target),
        joinedload(models.Scan.vulnerabilities)
    ).order_by(models.Scan.created_at.desc()).offset(skip).limit(limit).all()
    return scans

@router.get("/{scan_id}/report", response_model=schemas.Scan)
def get_scan_report(scan_id: int, db: Session = Depends(get_db)):
    """
    Retrieves the detailed report for a single scan by its ID.
    """
    db_scan = db.query(models.Scan).options(
        joinedload(models.Scan.target),
        joinedload(models.Scan.vulnerabilities)
    ).filter(models.Scan.id == scan_id).first()

    if db_scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

    return db_scan

@router.get("/{scan_id}/report/download")
def download_scan_report(scan_id: int, format: str = "pdf", db: Session = Depends(get_db)):
    """
    Downloads the scan report in a specified format (PDF by default).
    """
    db_scan = db.query(models.Scan).options(
        joinedload(models.Scan.target),
        joinedload(models.Scan.vulnerabilities)
    ).filter(models.Scan.id == scan_id).first()

    if db_scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

    if format.lower() == "pdf":
        pdf_bytes = report_generator.generate_pdf_report(db_scan)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f"attachment; filename=scan_report_{scan_id}.pdf"}
        )
    else:
        raise HTTPException(status_code=400, detail="Invalid format. Only 'pdf' is supported for download.")