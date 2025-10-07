import asyncio
import socket
import ipaddress
import json
from typing import List, Optional
from urllib.parse import urlparse
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session, joinedload
from fastapi.responses import Response
import redis
from rq import Queue

from app.db import models, schemas
from app.db.session import get_db
from app.services import scanner_orchestrator, report_generator
from app.services.websockets import manager
from app.api.dependencies import get_current_user
from app.core.config import settings
from app.core.limiter import limiter


router = APIRouter()

def validate_target_url(url: str):
    """
    Validates that the target URL's hostname does not resolve to a private,
    reserved, or loopback IP address to prevent internal network scanning.
    """
    try:
        hostname = urlparse(url).hostname
        if not hostname:
            raise ValueError("Hostname could not be parsed from URL.")
        
        # Resolve hostname to IP address
        ip_addr = socket.gethostbyname(hostname)
        ip = ipaddress.ip_address(ip_addr)
        
        if ip.is_private or ip.is_reserved or ip.is_loopback:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Scanning private or reserved IP addresses ({ip_addr}) is not allowed."
            )
    except socket.gaierror:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Could not resolve hostname: {hostname}")
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

def _create_scan_job(db: Session, target_url_str: str, scan_types: List[schemas.ScanType], auth_details: Optional[schemas.AuthDetails], user: models.User) -> models.Scan:
    """
    A reusable service function to validate a target and create a scan record in the database,
    linking it to the provided user.
    """
    validate_target_url(target_url_str)

    db_target = db.query(models.Target).filter(models.Target.url == target_url_str).first()
    
    auth_method = auth_details.method if auth_details else None
    auth_creds_json = json.dumps(auth_details.credentials) if auth_details and auth_details.credentials else None

    if not db_target:
        db_target = models.Target(url=target_url_str, auth_method=auth_method, auth_credentials=auth_creds_json)
        db.add(db_target)
    else:
        # Update target auth details if they change
        db_target.auth_method = auth_method
        db_target.auth_credentials = auth_creds_json

    db.commit()
    db.refresh(db_target)

    db_scan = models.Scan(
        target_id=db_target.id,
        status=models.ScanStatus.STARTED,
        profile=models.ScanProfile.FULL,
        scan_types=[st.value for st in scan_types],
        user_id=user.id  # Link the scan to the current user
    )
    db.add(db_scan)
    db.commit()
    db.refresh(db_scan, ["target"]) # Eagerly load the target relationship

    return db_scan

@router.post("/bulk", response_model=schemas.ScanBulkResponse, status_code=status.HTTP_202_ACCEPTED)
@limiter.limit("10/hour")
async def create_bulk_scan(
    request: Request,
    scan_req: schemas.ScanBulkCreate, 
    db: Session = Depends(get_db), 
    current_user: models.User = Depends(get_current_user)
):
    """Creates multiple scan jobs from a list of URLs for the current user."""
    if len(scan_req.urls) > 50:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="Cannot process more than 50 URLs in a single bulk request.")
    
    redis_conn = redis.from_url(str(settings.REDIS_URL))
    q = Queue('default', connection=redis_conn)
    success_count = 0
    failed_count = 0

    for url in scan_req.urls:
        try:
            target_url_str = str(url)
            db_scan = _create_scan_job(db, target_url_str, scan_req.scan_types, scan_req.auth, current_user)
            
            # --- THE FIX: Set job timeout to 1800 seconds (30 minutes) when enqueuing ---
            q.enqueue('app.services.scanner_orchestrator.run_full_scan', db_scan.id, db_scan.target.url, job_timeout=1800)
            
            # Broadcast the new scan to all connected clients
            db_scan_with_relations = db.query(models.Scan).options(joinedload(models.Scan.target)).filter(models.Scan.id == db_scan.id).one()
            scan_schema = schemas.Scan.model_validate(db_scan_with_relations)
            await manager.broadcast(scan_schema.model_dump())
            
            success_count += 1
        except HTTPException as e:
            print(f"Skipping invalid target in bulk request: {url}. Reason: {e.detail}")
            failed_count += 1
            continue

    return {
        "message": "Bulk scan request processed.",
        "successful": success_count,
        "failed": failed_count
    }

@router.post("/", response_model=schemas.Scan, status_code=status.HTTP_202_ACCEPTED)
@limiter.limit("30/hour")
async def create_scan(
    request: Request,
    scan_req: schemas.ScanCreate, 
    db: Session = Depends(get_db), 
    current_user: models.User = Depends(get_current_user)
):
    """Creates a single new scan for the current user."""
    redis_conn = redis.from_url(str(settings.REDIS_URL))
    q = Queue('default', connection=redis_conn)
    target_url_str = str(scan_req.url)
    db_scan = _create_scan_job(db, target_url_str, scan_req.scan_types, scan_req.auth, current_user)

    # --- THE FIX: Set job timeout to 1800 seconds (30 minutes) when enqueuing ---
    q.enqueue('app.services.scanner_orchestrator.run_full_scan', db_scan.id, db_scan.target.url, job_timeout=1800)
    
    # Eagerly load relationships for the initial broadcast
    db_scan_with_relations = db.query(models.Scan).options(
        joinedload(models.Scan.target),
        joinedload(models.Scan.vulnerabilities),
        joinedload(models.Scan.attack_paths)
    ).filter(models.Scan.id == db_scan.id).one()
    
    scan_schema = schemas.Scan.model_validate(db_scan_with_relations)
    await manager.broadcast(scan_schema.model_dump())

    return db_scan_with_relations

@router.post("/{scan_id}/cancel", status_code=status.HTTP_200_OK)
@limiter.limit("100/minute")
async def cancel_scan(
    request: Request,
    scan_id: int, 
    db: Session = Depends(get_db), 
    current_user: models.User = Depends(get_current_user)
):
    """Cancels a running scan that belongs to the current user."""
    db_scan = db.query(models.Scan).filter(models.Scan.id == scan_id, models.Scan.user_id == current_user.id).first()
    if not db_scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found or you do not have permission to access it.")
    
    if db_scan.status not in [models.ScanStatus.RUNNING, models.ScanStatus.STARTED]:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Scan is not in a cancellable state.")

    db_scan.status = models.ScanStatus.CANCELLED
    db.commit()
    
    db_scan_with_relations = db.query(models.Scan).options(
        joinedload(models.Scan.target),
        joinedload(models.Scan.vulnerabilities),
        joinedload(models.Scan.attack_paths)
    ).filter(models.Scan.id == scan_id).one()

    scan_schema = schemas.Scan.model_validate(db_scan_with_relations)
    await manager.broadcast(scan_schema.model_dump())
    
    return {"message": "Scan cancellation request sent."}

@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
@limiter.limit("100/minute")
def delete_scan(
    request: Request,
    scan_id: int, 
    db: Session = Depends(get_db), 
    current_user: models.User = Depends(get_current_user)
):
    """Deletes a specific scan and its associated vulnerabilities for the current user."""
    db_scan = db.query(models.Scan).filter(models.Scan.id == scan_id, models.Scan.user_id == current_user.id).first()
    if not db_scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found or you do not have permission to access it.")
    
    db.delete(db_scan)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)

@router.delete("/", status_code=status.HTTP_200_OK)
@limiter.limit("10/hour")
def delete_all_scans(
    request: Request,
    db: Session = Depends(get_db), 
    current_user: models.User = Depends(get_current_user)
):
    """Deletes ALL scans and associated vulnerabilities belonging to the current user."""
    try:
        scans_to_delete = db.query(models.Scan).filter(models.Scan.user_id == current_user.id).all()
        num_scans_deleted = len(scans_to_delete)

        if num_scans_deleted == 0:
            return {"message": "Successfully deleted 0 of your scans."}

        for scan in scans_to_delete:
            db.delete(scan)
        
        db.commit()

        print(f"User {current_user.email} deleted {num_scans_deleted} scans.")
        return {"message": f"Successfully deleted {num_scans_deleted} of your scans."}
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=f"Failed to delete scans: {str(e)}")

@router.get("/", response_model=List[schemas.Scan])
@limiter.limit("100/minute")
def read_scans(
    request: Request,
    skip: int = 0, 
    limit: int = 200, 
    db: Session = Depends(get_db), 
    current_user: models.User = Depends(get_current_user)
):
    """Retrieves all scans belonging to the current user."""
    scans = db.query(models.Scan).filter(models.Scan.user_id == current_user.id).options(
        joinedload(models.Scan.target),
        joinedload(models.Scan.vulnerabilities),
        joinedload(models.Scan.attack_paths)
    ).order_by(models.Scan.created_at.desc()).offset(skip).limit(limit).all()
    return scans

@router.get("/{scan_id}/report", response_model=schemas.Scan)
@limiter.limit("100/minute")
def get_scan_report(
    request: Request,
    scan_id: int, 
    db: Session = Depends(get_db), 
    current_user: models.User = Depends(get_current_user)
):
    """Retrieves a detailed report for a single scan belonging to the current user."""
    db_scan = db.query(models.Scan).options(
        joinedload(models.Scan.target),
        joinedload(models.Scan.vulnerabilities),
        joinedload(models.Scan.attack_paths)
    ).filter(models.Scan.id == scan_id, models.Scan.user_id == current_user.id).first()
    
    if db_scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found or you do not have permission to access it.")
    return db_scan

@router.get("/{scan_id}/report/download")
@limiter.limit("30/minute")
def download_scan_report(
    request: Request,
    scan_id: int, 
    format: str = "pdf", 
    db: Session = Depends(get_db), 
    current_user: models.User = Depends(get_current_user)
):
    """Generates and serves a downloadable report for a scan belonging to the current user."""
    db_scan = db.query(models.Scan).options(
        joinedload(models.Scan.target),
        joinedload(models.Scan.vulnerabilities),
        joinedload(models.Scan.attack_paths)
    ).filter(models.Scan.id == scan_id, models.Scan.user_id == current_user.id).first()
    
    if db_scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found or you do not have permission to access it.")
    
    if format.lower() == "pdf":
        pdf_bytes = report_generator.generate_pdf_report(db_scan)
        return Response(
            content=pdf_bytes, 
            media_type="application/pdf", 
            headers={"Content-Disposition": f"attachment; filename=scan_report_{scan_id}.pdf"}
        )
    else:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid format. Only 'pdf' is supported.")