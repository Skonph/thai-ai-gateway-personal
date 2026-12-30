# Stage 1: Build virtual environment (git only exists in builder, never in runtime image)
FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /build

RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/* && \
    python3 -m venv /opt/venv

ENV PATH="/opt/venv/bin:${PATH}"

COPY requirements-docker.txt pyproject.toml README.md AI_INSTALL_PROMPT.md ./
COPY config ./config
COPY src ./src

RUN pip install --no-cache-dir --upgrade pip "setuptools>=84.1.0" && \
    pip install --no-cache-dir -r requirements-docker.txt && \
    pip install --no-cache-dir --no-deps "thai-ai-gateway @ git+https://github.com/Skonph/thai-ai-gateway.git@v1.6.0" && \
    pip install --no-cache-dir --no-deps .

# Stage 2: Minimal non-root runtime image (no git, no build toolchain)
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:${PATH}"

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY config ./config
COPY src ./src
COPY AI_INSTALL_PROMPT.md ./

RUN useradd -m -u 10001 personal && \
    mkdir -p /app/data /app/knowledge_base && \
    chown -R personal:personal /app

USER personal
EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --retries=5 \
  CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"]

CMD ["uvicorn", "thai_ai_gateway_personal.app:app", "--host", "0.0.0.0", "--port", "8000"]
