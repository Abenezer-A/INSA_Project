# =================================================================
# STAGE 1: The "builder" stage to download all external binaries
# This is the final, corrected, and most reliable version.
# =================================================================
FROM alpine:latest AS builder

# Set versions for the tools
ENV SUBFINDER_VERSION=2.6.0
ENV NUCLEI_VERSION=3.4.10
ENV DALFOX_VERSION=2.12.0

# Install build dependencies
RUN apk add --no-cache curl unzip tar git # Added git

# Create a clean final destination for our tools
RUN mkdir /tools

#
# --- ATOMIC INSTALLATION STEPS ---
#

# Install Subfinder (this is a zip archive)
WORKDIR /tmp/subfinder
RUN curl -L "https://github.com/projectdiscovery/subfinder/releases/download/v${SUBFINDER_VERSION}/subfinder_${SUBFINDER_VERSION}_linux_amd64.zip" -o subfinder.zip && \
    unzip subfinder.zip && \
    mv subfinder /tools/

# Install Nuclei (this is a zip archive)
WORKDIR /tmp/nuclei
RUN curl -L "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip" -o nuclei.zip && \
    unzip nuclei.zip && \
    mv nuclei /tools/

# Install Dalfox (this is a tar.gz archive)
WORKDIR /tmp/dalfox
RUN curl -fL "https://github.com/hahwul/dalfox/releases/download/v2.12.0/dalfox-linux-amd64.tar.gz" -o dalfox.tar.gz && \
    tar -xzf dalfox.tar.gz && \
    mv dalfox-linux-amd64 /tools/dalfox && \
    chmod +x /tools/dalfox && \
    rm dalfox.tar.gz

# --- NEW: Install latest sqlmap from Git ---
RUN git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git /tools/sqlmap


# =================================================================
# STAGE 2: The final application image
# =================================================================
FROM mcr.microsoft.com/playwright/python:v1.55.0-jammy

# Set work directory for the application
WORKDIR /app

# --- CORRECTED: Install Python dependencies WITHOUT sqlmap from apt ---
COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt && \
    apt-get update && \
    apt-get install -y git && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

# Copy the pre-downloaded, clean binaries from the 'builder' stage's /tools directory.
COPY --from=builder /tools/subfinder /usr/local/bin/
COPY --from=builder /tools/nuclei /usr/local/bin/
COPY --from=builder /tools/dalfox /usr/local/bin/
# --- NEW: Copy sqlmap and create a symlink to make it executable from anywhere ---
COPY --from=builder /tools/sqlmap /opt/sqlmap
RUN ln -s /opt/sqlmap/sqlmap.py /usr/local/bin/sqlmap

# --- THE CRITICAL FIX: SELECTIVE TEMPLATE INSTALL ---
# Use Git sparse checkout to download ONLY the template directories we actually use.
# This makes the image smaller and the build faster.
RUN echo "Initializing sparse checkout for Nuclei templates..." && \
    NUCLEI_TEMPLATE_DIR=/root/nuclei-templates && \
    mkdir -p $NUCLEI_TEMPLATE_DIR && \
    cd $NUCLEI_TEMPLATE_DIR && \
    git init && \
    git remote add origin https://github.com/projectdiscovery/nuclei-templates.git && \
    git config core.sparseCheckout true && \
    # Specify the exact directories needed by our orchestrator
    echo "cves/" >> .git/info/sparse-checkout && \
    echo "ssrf/" >> .git/info/sparse-checkout && \
    echo "misconfiguration/" >> .git/info/sparse-checkout && \
    echo "vulnerabilities/ssti/" >> .git/info/sparse-checkout && \
    echo "vulnerabilities/injection/" >> .git/info/sparse-checkout && \
    echo "exposed-panels/" >> .git/info/sparse-checkout && \
    # Download the specified templates (and only those templates)
    echo "Pulling selected templates..." && \
    git pull --depth=1 origin main && \
    echo "Template installation complete."

# --- CORRECTED VERIFICATION STEP ---
# Verify that tools are installed and Nuclei can find its templates
RUN nuclei -version && \
    dalfox version && \
    subfinder -version && \
    sqlmap --version && \
    nuclei -tl

# Copy backend app code
COPY backend/app ./app

# Copy wait script and make it executable
COPY backend/wait-for-it.sh ./wait-for-it.sh
RUN chmod +x ./wait-for-it.sh

# Expose backend port
EXPOSE 8000

# Run backend server
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]