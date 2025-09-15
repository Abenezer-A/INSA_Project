import asyncio
import socket
import ipaddress
import json
from typing import List
from urllib.parse import urlparse
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks, status
from sqlalchemy.orm import Session, joinedload
from fastapi.responses import Response

from app.db import models, schemas
from app.db.session import get_db
from app.services import scanner_orchestrator, report_generator
from app.services.websockets import manager

router = APIRouter()

def validate_target_url(url: str):
    try:
        hostname = urlparse(url).hostname
        if not hostname:
            raise ValueError("Hostname could not be parsed from URL.")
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

def run_scan_in_background(scan_id: int, target_url: str):
    asyncio.run(scanner_orchestrator.run_full_scan(scan_id, target_url))

@router.post("/", response_model=schemas.Scan, status_code=status.HTTP_202_ACCEPTED)
async def create_scan(scan_req: schemas.ScanCreate, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    target_url_str = str(scan_req.url)
    validate_target_url(target_url_str)

    db_target = db.query(models.Target).filter(models.Target.url == target_url_str).first()
    
    auth_method = scan_req.auth.method if scan_req.auth else None
    auth_creds_json = json.dumps(scan_req.auth.credentials) if scan_req.auth and scan_req.auth.credentials else None

    if not db_target:
        db_target = models.Target(url=target_url_str, auth_method=auth_method, auth_credentials=auth_creds_json)
        db.add(db_target)
    else:
        db_target.auth_method = auth_method
        db_target.auth_credentials = auth_creds_json

    db.commit()
    db.refresh(db_target)

    db_scan = models.Scan(target_id=db_target.id, status=models.ScanStatus.STARTED, profile=scan_req.profile)
    db.add(db_scan)
    db.commit()
    db.refresh(db_scan)
    
    background_tasks.add_task(run_scan_in_background, scan_id=db_scan.id, target_url=db_target.url)
    
    db.refresh(db_scan, attribute_names=['target'])
    
    scan_schema = schemas.Scan.model_validate(db_scan)
    await manager.broadcast(scan_schema.model_dump())

    return db_scan

@router.post("/{scan_id}/cancel", status_code=status.HTTP_200_OK)
async def cancel_scan(scan_id: int, db: Session = Depends(get_db)):
    db_scan = db.query(models.Scan).filter(models.Scan.id == scan_id).first()
    if not db_scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    
    if db_scan.status not in [models.ScanStatus.RUNNING, models.ScanStatus.STARTED]:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Scan is not in a cancellable state.")

    db_scan.status = models.ScanStatus.FAILED
    db.commit()
    db.refresh(db_scan)

    db.refresh(db_scan, attribute_names=['target', 'vulnerabilities'])
    scan_schema = schemas.Scan.model_validate(db_scan)
    await manager.broadcast(scan_schema.model_dump())
    
    return {"message": "Scan cancellation initiated."}

@router.delete("/", status_code=status.HTTP_200_OK)
def delete_all_scans(db: Session = Depends(get_db)):
    """Deletes all scans and their associated vulnerabilities."""
    try:
        num_vulns_deleted = db.query(models.Vulnerability).delete()
        num_scans_deleted = db.query(models.Scan).delete()
        db.commit()
        print(f"Deleted {num_scans_deleted} scans and {num_vulns_deleted} vulnerabilities.")
        return {"message": f"Successfully deleted {num_scans_deleted} scans."}
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=f"Failed to delete scans: {e}")

@router.get("/", response_model=List[schemas.Scan])
def read_scans(skip: int = 0, limit: int = 200, db: Session = Depends(get_db)):
    scans = db.query(models.Scan).options(
        joinedload(models.Scan.target),
        joinedload(models.Scan.vulnerabilities)
    ).order_by(models.Scan.created_at.desc()).offset(skip).limit(limit).all()
    return scans

@router.get("/{scan_id}/report", response_model=schemas.Scan)
def get_scan_report(scan_id: int, db: Session = Depends(get_db)):
    db_scan = db.query(models.Scan).options(
        joinedload(models.Scan.target),
        joinedload(models.Scan.vulnerabilities)
    ).filter(models.Scan.id == scan_id).first()
    if db_scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return db_scan

@router.get("/{scan_id}/report/download")
def download_scan_report(scan_id: int, format: str = "pdf", db: Session = Depends(get_db)):
    db_scan = db.query(models.Scan).options(
        joinedload(models.Scan.target),
        joinedload(models.Scan.vulnerabilities)
    ).filter(models.Scan.id == scan_id).first()
    if db_scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    if format.lower() == "pdf":
        pdf_bytes = report_generator.generate_pdf_report(db_scan)
        return Response(content=pdf_bytes, media_type="application/pdf", headers={"Content-Disposition": f"attachment; filename=scan_report_{scan_id}.pdf"})
    else:
        raise HTTPException(status_code=400, detail="Invalid format. Only 'pdf' is supported.")