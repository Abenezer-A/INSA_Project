from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

# Local application imports
from app.api.endpoints import targets, scans, health  # Import the new health endpoint router
from app.core.config import settings
from app.db.session import engine
from app.db import models

# Creates the database tables based on the models defined in `app/db/models.py`.
# This is useful for development. For production, a migration tool like Alembic is recommended.
models.Base.metadata.create_all(bind=engine)

# Initialize the FastAPI application instance with metadata
app = FastAPI(
    title=settings.PROJECT_NAME,
    description="An advanced, API-driven web vulnerability scanner.",
    version="1.0.0",
    openapi_url=f"{settings.API_V1_STR}/openapi.json",
    docs_url="/docs",
    redoc_url="/redoc"
)

# Set up Cross-Origin Resource Sharing (CORS) middleware.
# This is essential for allowing the React frontend (running on localhost:3000)
# to communicate with this backend API (running on localhost:8000).
app.add_middleware(
    CORSMiddleware,
    # In a real production environment, you would restrict this to your frontend's actual domain.
    # For local development and flexibility, "*" is acceptable.
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],  # Allows all standard HTTP methods (GET, POST, etc.).
    allow_headers=["*"],  # Allows all headers.
)


# --- API Router Registration ---

# Include the main application routers for managing targets and scans.
app.include_router(targets.router, prefix=f"{settings.API_V1_STR}/targets", tags=["Targets"])
app.include_router(scans.router, prefix=f"{settings.API_V1_STR}/scans", tags=["Scans"])

# Include the new health check router.
# This provides an unauthenticated endpoint for monitoring system status.
app.include_router(health.router, prefix="/health", tags=["Health"])


# Define a root endpoint for a simple welcome message or initial API check.
@app.get("/", tags=["Root"])
def read_root():
    """
    Root endpoint for the API. Provides a simple welcome message.
    """
    return {"message": f"Welcome to the {settings.PROJECT_NAME} API"}