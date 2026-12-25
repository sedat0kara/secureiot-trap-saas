FROM python:3.12-slim

# Security hardening
RUN groupadd -r honeypot && useradd -r -g honeypot honeypot

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY listener.py .

# Non-root
USER honeypot

# Read-only filesystem enforced by docker-compose
EXPOSE 2222 2323 1883 8080

CMD ["python", "-u", "listener.py"]
