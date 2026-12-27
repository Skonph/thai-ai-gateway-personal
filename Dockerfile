FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# git is needed only while installing the pinned thai-ai-gateway v1.5.1 tag
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml README.md AI_INSTALL_PROMPT.md ./
COPY config ./config
COPY src ./src

RUN pip install --no-cache-dir --upgrade pip && pip install --no-cache-dir . && \
    useradd -m -u 10001 personal && \
    mkdir -p /app/data /app/knowledge_base && \
    chown -R personal:personal /app

USER personal
EXPOSE 8000

CMD ["uvicorn", "thai_ai_gateway_personal.app:app", "--host", "0.0.0.0", "--port", "8000"]
