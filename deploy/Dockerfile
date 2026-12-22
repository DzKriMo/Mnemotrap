# The dashboard is built first and served by the API. All services share the image.

FROM node:24-alpine AS dashboard
WORKDIR /build
COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci
COPY dashboard/ ./
RUN npm run build

FROM python:3.12-slim-bookworm
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src/ src/
RUN pip install --no-cache-dir ".[service]"
COPY --from=dashboard /build/dist /app/dashboard
ENV MNEMOTRAP_DASHBOARD=/app/dashboard PYTHONUNBUFFERED=1
RUN useradd --system --no-create-home mnemotrap
USER mnemotrap
