# ==============================
# Backend Dockerfile (Fixed)
# ==============================

# Use the official Playwright base image (includes Python + Chromium + deps)
FROM mcr.microsoft.com/playwright/python:v1.54.0-jammy

# Set work directory
WORKDIR /app

# Install Python dependencies
COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

# Copy backend app code
COPY backend/app ./app

# Copy wait script if needed
COPY backend/wait-for-it.sh ./wait-for-it.sh
RUN chmod +x ./wait-for-it.sh

# Expose backend port
EXPOSE 8000

# Run backend server (use wait-for-it if DB is required)
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

