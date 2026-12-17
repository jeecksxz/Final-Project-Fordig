# ======================================================================
# INFRA (Orang 1)
# Image aplikasi Evidence Locker. openssl dipakai untuk anchor RFC 3161.
# ======================================================================
FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY scripts ./scripts
COPY verify.py .

# Wajib 1 worker: lock, sesi login, dan watcher ada di memori satu proses.
# --proxy-headers supaya IP asli user (dari Nginx) tercatat di audit log.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", \
     "--proxy-headers", "--forwarded-allow-ips", "*"]
