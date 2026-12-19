# UNVERIFIED: not built in the development sandbox (no Docker available). Build and test before relying on it.
FROM python:3.12-slim
ARG GITLEAKS_VERSION=8.30.1
ARG TRIVY_VERSION=0.77.0
ARG GRYPE_VERSION=0.124.0
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates && rm -rf /var/lib/apt/lists/* \
 && curl -sSL https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz | tar xz -C /usr/local/bin gitleaks \
 && curl -sSL https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz | tar xz -C /usr/local/bin trivy \
 && curl -sSL https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_linux_amd64.tar.gz | tar xz -C /usr/local/bin grype \
 && python -m venv /opt/tools && /opt/tools/bin/pip install --no-cache-dir semgrep==1.190.0 checkov==3.2.334
WORKDIR /app
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt bandit==1.9.4 pip-audit==2.10.1
COPY backend/ .
RUN useradd -r -u 10001 sentinel && mkdir -p /workspaces && chown sentinel /workspaces
USER sentinel
ENV SENTINEL_TOOLS_PATH=/opt/tools/bin SENTINEL_SCAN_ROOT=/workspaces
EXPOSE 8000
ENV SENTINEL_ENVIRONMENT=production
CMD ["sh", "-c", "alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port 8000"]
