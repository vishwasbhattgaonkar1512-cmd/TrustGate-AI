FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN groupadd --system trustgate && useradd --system --gid trustgate --create-home trustgate

COPY backend/requirements.lock.txt /app/requirements.lock.txt
RUN pip install --no-cache-dir -r /app/requirements.lock.txt

COPY backend/trustgate /app/trustgate

RUN mkdir -p /var/lib/trustgate/imports && chown -R trustgate:trustgate /app /var/lib/trustgate

USER trustgate

EXPOSE 8000

CMD ["uvicorn", "trustgate.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
