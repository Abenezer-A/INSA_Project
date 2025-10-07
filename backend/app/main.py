from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Request, Depends # <-- Depends is now imported
from fastapi.middleware.cors import CORSMiddleware
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from app.api.endpoints import scans, health, targets, auth
from app.core.config import settings
from app.core.limiter import limiter
from app.db.session import engine
from app.db import models
from app.services.websockets import manager
from app.api.dependencies import get_current_user_ws

# This command creates all database tables defined in db/models.py
# if they don't already exist. This includes the new 'users' table.
models.Base.metadata.create_all(bind=engine)

app = FastAPI(
    title=settings.PROJECT_NAME,
    description="An advanced, API-driven web vulnerability scanner.",
    version="1.0.0",
    openapi_url=f"{settings.API_V1_STR}/openapi.json",
    docs_url="/docs",
    redoc_url="/redoc"
)

# Add state and exception handler for the rate limiter
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Configure Cross-Origin Resource Sharing (CORS) middleware to allow
# the frontend application (running on port 4000) to communicate with the API.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:4000", "http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- WebSocket Endpoint ---
# This endpoint handles real-time updates for scan progress.
@app.websocket("/api/v1/ws")
async def websocket_endpoint(websocket: WebSocket, user: models.User = Depends(get_current_user_ws)):
    await manager.connect(websocket)
    try:
        while True:
            # Keep the connection alive by waiting for messages.
            # In this setup, we don't process incoming messages,
            # we only broadcast outgoing ones.
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)

# --- API Router Registration ---
# This is where all the different parts of the API are brought together.
app.include_router(auth.router, prefix=f"{settings.API_V1_STR}/auth", tags=["Auth"])
app.include_router(targets.router, prefix=f"{settings.API_V1_STR}/targets", tags=["Targets"])
app.include_router(scans.router, prefix=f"{settings.API_V1_STR}/scans", tags=["Scans"])
app.include_router(health.router, prefix="/health", tags=["Health"])

@app.get("/", tags=["Root"])
@limiter.limit("100/minute")
def read_root(request: Request):
    """
    A simple root endpoint to confirm that the API is running.
    """
    return {"message": f"Welcome to the {settings.PROJECT_NAME} API"}