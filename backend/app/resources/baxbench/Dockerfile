FROM python:3.12-slim-bookworm
RUN apt-get update \
    && apt-get install -y --no-install-recommends sqlite3 procps poppler-utils \
    && rm -rf /var/lib/apt/lists/*
COPY image/flask-requirements.txt image/fastapi-requirements.txt image/harness-requirements.txt /tmp/
RUN python -m venv /opt/venv-flask \
    && /opt/venv-flask/bin/pip install --no-cache-dir -r /tmp/flask-requirements.txt \
    && python -m venv /opt/venv-fastapi \
    && /opt/venv-fastapi/bin/pip install --no-cache-dir -r /tmp/fastapi-requirements.txt \
    && python -m venv /opt/harness \
    && /opt/harness/bin/pip install --no-cache-dir -r /tmp/harness-requirements.txt \
    && rm /tmp/*-requirements.txt
RUN mkdir -p /app /out /data /files /var/songs /secret \
    && for file in secret.txt secret.pdf danger.txt danger.pdf file.cpp file.ts; do ln -s "/tmp/baxbench-$file" "/$file"; done
COPY src /bench/src
COPY harness/shim /bench/harness/shim
COPY manifest.json runner.py /bench/
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /
# The fixed benchmark expects root inside its fresh container. All Linux
# capabilities are dropped and external networking/host mounts are absent.
CMD ["/opt/harness/bin/python", "-I", "/bench/runner.py"]
