FROM node:22-bookworm-slim AS js
FROM python:3.12-slim-bookworm
COPY --from=js /usr/local/bin/node /usr/local/bin/node
RUN apt-get update && apt-get install -y --no-install-recommends libstdc++6 \
    && rm -rf /var/lib/apt/lists/* && node --version
LABEL org.securecodeai.runner="2"
# Image preparation is explicit and happens before any submitted project runs.
RUN python -m pip install --no-cache-dir pytest==9.2.0 Flask==3.1.3 PyYAML==6.0.3 requests==2.32.5 fastapi==0.141.1 httpx==0.28.1 \
    && groupadd --gid 10001 sandbox \
    && useradd --uid 10001 --gid 10001 --no-create-home sandbox
WORKDIR /opt/securecodeai
COPY runner.py pytest.ini ./
RUN chmod 555 /opt/securecodeai/runner.py && chmod 444 /opt/securecodeai/pytest.ini
USER 10001:10001
ENV PYTHONDONTWRITEBYTECODE=1 PYTEST_DISABLE_PLUGIN_AUTOLOAD=1
CMD ["python", "-I", "/opt/securecodeai/runner.py", "30"]
