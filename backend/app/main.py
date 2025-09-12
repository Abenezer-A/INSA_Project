from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.endpoints import scans, health
from app.core.config import settings
from app.db.session import engine
from app.db import models

# This command creates the database tables based on the models defined in db/models.py
# It will run the first time the application starts.
models.Base.metadata.create_all(bind=engine)

app = FastAPI(
    title=settings.PROJECT_NAME,
    description="An advanced, API-driven web vulnerability scanner.",
    version="1.0.0",
    openapi_url=f"{settings.API_V1_STR}/openapi.json",
    docs_url="/docs",
    redoc_url="/redoc"
)

# RE-ADDED: This middleware is a robust safeguard. It allows the frontend
# origin to access the API, providing a fallback if the Nginx proxy is ever
# misconfigured or bypassed (e.g., in development).
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:4000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- API Router Registration ---
# This includes the routes defined in the 'scans' and 'health' endpoint files.
app.include_router(scans.router, prefix=f"{settings.API_V1_STR}/scans", tags=["Scans"])
app.include_router(health.router, prefix="/health", tags=["Health"])

@app.get("/", tags=["Root"])
def read_root():
    """
    A simple root endpoint to confirm the API is running.
    """
    return {"message": f"Welcome to the {settings.PROJECT_NAME} API"}