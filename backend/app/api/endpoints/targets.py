from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError
import json

# Local application imports
from app.db import models, schemas
from app.db.session import get_db

# Create a new router for all target-related API endpoints
router = APIRouter()


@router.post("/", response_model=schemas.Target, status_code=status.HTTP_201_CREATED)
def create_target(target: schemas.TargetCreate, db: Session = Depends(get_db)):
    """
    Create a new target URL in the database, now with support for authentication details.

    - **url**: The root URL of the target application to scan.
    - **verify_ssl**: Whether to verify the target's SSL certificate.
    - **auth_method**: The authentication method to use (e.g., "cookie", "bearer").
    - **auth_credentials**: A JSON object containing the necessary credentials.
        - For "cookie": `{"name": "sessionid", "value": "your_cookie_value"}`
        - For "bearer": `{"token": "your_bearer_token"}`
    """
    # Convert the auth_credentials dictionary to a JSON string for database storage.
    # This is necessary because the database field is of type Text.
    credentials_json_string = json.dumps(target.auth_credentials) if target.auth_credentials else None
    
    db_target = models.Target(
        url=str(target.url), # Ensure URL is a string
        verify_ssl=target.verify_ssl,
        auth_method=target.auth_method,
        auth_credentials=credentials_json_string
    )
    
    try:
        db.add(db_target)
        db.commit()
        db.refresh(db_target)
        return db_target
    except IntegrityError:
        # If the URL is already in the database, it will violate the 'unique' constraint.
        db.rollback()
        # Find the existing target to provide a more helpful error message.
        existing_target = db.query(models.Target).filter(models.Target.url == str(target.url)).first()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Target URL '{target.url}' already exists with ID {existing_target.id}."
        )


@router.get("/{target_id}", response_model=schemas.Target)
def read_target(target_id: int, db: Session = Depends(get_db)):
    """
    Retrieve a specific target by its unique ID.
    
    The `auth_credentials` field will be automatically converted from a JSON string
    back to a JSON object by the Pydantic schema validator.
    """
    db_target = db.query(models.Target).filter(models.Target.id == target_id).first()
    if db_target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")
    return db_target


@router.get("/", response_model=List[schemas.Target])
def read_targets(skip: int = 0, limit: int = 100, db: Session = Depends(get_db)):
    """
    Retrieve a list of all targets from the database, with support for pagination.
    """
    targets = db.query(models.Target).order_by(models.Target.id.desc()).offset(skip).limit(limit).all()
    return targets


@router.delete("/{target_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_target(target_id: int, db: Session = Depends(get_db)):
    """
    Delete a target and all of its associated scans and vulnerabilities from the database.
    """
    db_target = db.query(models.Target).filter(models.Target.id == target_id).first()
    if db_target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")
    
    db.delete(db_target)
    db.commit()
    # Return nothing on successful deletion, per HTTP 204.
    return None