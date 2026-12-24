FROM node:24.19.0-alpine AS frontend
WORKDIR /build/frontend
COPY frontend/package.json frontend/pnpm-lock.yaml frontend/pnpm-workspace.yaml ./
RUN npm install --global pnpm@11.29.1 && pnpm install --frozen-lockfile
COPY frontend/ ./
RUN pnpm build

FROM python:3.12-slim
ARG CATS_VERSION=""
ENV CATS_VERSION="${CATS_VERSION}"
ARG COSIGN_VERSION=2.6.6
ARG COSIGN_SHA256=5fa3aa8eb78b8bdb29f129ee080a7581b411fa2240e270174f8b0ce18ef78905
RUN apt-get update && apt-get -y upgrade && apt-get install -y --no-install-recommends curl ca-certificates \
    && curl --fail --location --retry 3 "https://github.com/sigstore/cosign/releases/download/v${COSIGN_VERSION}/cosign-linux-amd64" -o /tmp/cosign \
    && echo "${COSIGN_SHA256}  /tmp/cosign" | sha256sum -c - \
    && install -m 0755 /tmp/cosign /usr/local/bin/cosign \
    && rm /tmp/cosign && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY LICENSE /app/LICENSE
# Fail the connected image build if its offline intelligence payload is missing or altered.
RUN python -m app.embedded_intelligence --verify
COPY validator_server.py ./validator_server.py
COPY --from=frontend /build/app/static/frontend ./app/static/frontend
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
