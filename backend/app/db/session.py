from sqlalchemy import create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from app.core.config import settings

# Create the SQLAlchemy engine using the database URL from settings
engine = create_engine(
    str(settings.DATABASE_URL),
    # 'pool_pre_ping' checks if the connection is still alive before using it
    pool_pre_ping=True
)

# Create a configured "Session" class
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

# Create a base class for our ORM models to inherit from
Base = declarative_base()

# --- FastAPI Dependency ---
def get_db():
    """
    A generator function that yields a database session for each incoming request.
    This is the recommended pattern for session management in FastAPI.
    It ensures that the database session is always closed after the request is finished,
    even if an error occurs.
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
