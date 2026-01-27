FROM python:3.11-slim

LABEL maintainer="your.email@university.edu"
LABEL description="IoT Botnet Security Framework - Samsung IoT Protection"
LABEL version="2.0.0"

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

# Dependencias del sistema (Scapy / pcap)
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libpcap-dev \
    && rm -rf /var/lib/apt/lists/*

# Dependencias Python
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copiar código principal
COPY src/ ./src/

# Copiar plugins (están en la raíz)
COPY plugins/ ./plugins/

# Persistencia
RUN mkdir -p /app/data/storage \
    /app/data/logs \
    /app/data/forensics

# Usuario no-root
RUN useradd -m -u 1000 framework && \
    chown -R framework:framework /app
USER framework

# Comando de arranque
CMD ["python", "-m", "src.main"]


