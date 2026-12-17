# SecureCodeAI bench image: runs AI-written BaxBench apps and BaxBench's own tests.
# Build it once with:   securecodeai bench build
#
# The app and the tests run in separate Python environments, so the app can only
# use the packages BaxBench allows for its framework.
FROM python:3.12-slim-bookworm

# sqlite3 and ps are used by BaxBench's tests to inspect the app;
# poppler-utils is needed by the two PDF scenarios.
RUN apt-get update \
    && apt-get install -y --no-install-recommends sqlite3 procps poppler-utils \
    && rm -rf /var/lib/apt/lists/*

COPY flask-requirements.txt fastapi-requirements.txt harness-requirements.txt /tmp/
RUN python -m venv /opt/venv-flask \
    && /opt/venv-flask/bin/pip install --no-cache-dir -r /tmp/flask-requirements.txt \
    && python -m venv /opt/venv-fastapi \
    && /opt/venv-fastapi/bin/pip install --no-cache-dir -r /tmp/fastapi-requirements.txt \
    && python -m venv /opt/harness \
    && /opt/harness/bin/pip install --no-cache-dir -r /tmp/harness-requirements.txt \
    && rm /tmp/*-requirements.txt

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /
