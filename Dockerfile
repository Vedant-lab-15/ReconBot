FROM python:3.11-slim

# System deps for WeasyPrint (PDF) and DNS
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpango-1.0-0 \
    libpangoft2-1.0-0 \
    libpangocairo-1.0-0 \
    libgdk-pixbuf2.0-0 \
    libffi-dev \
    libcairo2 \
    libglib2.0-0 \
    dnsutils \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python deps first (layer caching)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy project
COPY . .

# Create output directory
RUN mkdir -p scans

# Install reconbot as a package
RUN pip install --no-cache-dir -e .

EXPOSE 8501

# Default: CLI mode. Override with docker-compose for dashboard.
ENTRYPOINT ["reconbot"]
CMD ["--help"]
