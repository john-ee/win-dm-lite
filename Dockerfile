FROM python:3.12-slim

WORKDIR /app

# System deps for lxml and cryptography
RUN apt-get update && apt-get install -y --no-install-recommends \
    libxml2-dev libxslt1-dev gcc libffi-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Certs and DB volume
VOLUME ["/app/certs", "/app/data"]

EXPOSE 443

CMD ["uvicorn", "main:app", \
     "--host", "0.0.0.0", \
     "--port", "443", \
     "--ssl-keyfile", "./certs/server.key", \
     "--ssl-certfile", "./certs/server.crt"]
