from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
import requests
import redis

from app.db.session import get_db
from app.core.config import settings

router = APIRouter()

@router.get("/", status_code=status.HTTP_200_OK)
def health_check(db: Session = Depends(get_db)):
    """
    Performs a health check on all connected services.
    """
    services = {
        "database": "offline",
        "redis": "offline",
        "oob_service": "offline"
    }
    overall_status = "ok"

    # Check Database
    try:
        db.execute("SELECT 1")
        services["database"] = "ok"
    except Exception:
        overall_status = "error"

    # Check Redis
    try:
        redis_conn = redis.from_url(str(settings.REDIS_URL), decode_responses=True)
        redis_conn.ping()
        services["redis"] = "ok"
    except Exception:
        overall_status = "error"

    # Check OOB Service
    try:
        # The OOB service doesn't have a root endpoint, so a 404 is expected and OK.
        response = requests.get(str(settings.OOB_SERVICE_URL), timeout=5)
        if response.status_code == 404: 
            services["oob_service"] = "ok"
        else:
             overall_status = "error"
    except requests.RequestException:
        overall_status = "error"

    if overall_status == "error":
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"status": "error", "services": services}
        )

    return {"status": "ok", "services": services}