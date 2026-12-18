# UNVERIFIED: not built in the development sandbox (no Docker available). Build and test before relying on it.
FROM python:3.12-slim
ARG GITLEAKS_VERSION=8.30.1
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates && rm -rf /var/lib/apt/lists/* \
 && curl -sSL https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz | tar xz -C /usr/local/bin gitleaks \
 && python -m venv /opt/tools && /opt/tools/bin/pip install --no-cache-dir semgrep==1.190.0
WORKDIR /app
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt bandit==1.9.4 pip-audit==2.10.1
COPY backend/ .
RUN useradd -r -u 10001 sentinel && mkdir -p /workspaces && chown sentinel /workspaces
USER sentinel
ENV SENTINEL_TOOLS_PATH=/opt/tools/bin SENTINEL_SCAN_ROOT=/workspaces
EXPOSE 8000
CMD ["sh", "-c", "alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port 8000"]
