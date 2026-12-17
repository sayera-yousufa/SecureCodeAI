FROM python:3.12-slim
WORKDIR /opt/securecodeai
COPY requirements.txt requirements-postgres.txt ./
RUN python -m pip install --no-cache-dir -r requirements.txt -r requirements-postgres.txt \
    && groupadd --gid 10002 appuser \
    && useradd --uid 10002 --gid 10002 --no-create-home appuser
COPY backend/ backend/
COPY frontend/dist/ frontend/dist/
RUN mkdir -p data && chown appuser:appuser data
USER appuser
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/opt/securecodeai/backend
EXPOSE 8000
# This web container intentionally has no Docker socket. Use the recommended
# host application + Docker sandbox setup for isolated runtime validation.
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
