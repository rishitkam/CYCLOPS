# CYCLOPS — single-container image: FastAPI backend + engine + static frontend.
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    CYCLOPS_MAX_UPLOAD_BYTES=1073741824

LABEL org.opencontainers.image.source="https://github.com/rishitkam/CYCLOPS" \
      org.opencontainers.image.description="Finds attacks on a network when you can only see one direction of the traffic"

WORKDIR /app
COPY requirements.txt ./
COPY halfsight/ ./halfsight/
COPY backend/ ./backend/
COPY frontend/ ./frontend/
COPY eval/results/ ./eval/results/
COPY pcaps/real/ ./pcaps/real/

RUN pip install --no-cache-dir -r backend/requirements.txt

EXPOSE 8000

# Engine (halfsight) resolves from CWD; backend serves the frontend at /.
CMD ["uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000"]
