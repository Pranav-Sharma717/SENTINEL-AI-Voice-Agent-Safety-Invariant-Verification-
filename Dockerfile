# Minimal pinned Python 3.12 runtime image for Sentinel (immutable multi-platform digest)
FROM python:3.12.10-slim@sha256:fd95fa221297a88e1cf49c55ec1828edd7c5a428187e67b5d1805692d11588db

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src

WORKDIR /app

# Create non-root execution user
RUN useradd --create-home --shell /bin/bash sentinel

COPY pyproject.toml requirements-dev.lock ./
COPY src/ ./src/
COPY policies/ ./policies/
COPY data/ ./data/
COPY benchmarks/ ./benchmarks/

RUN mkdir -p /app/out && chown -R sentinel:sentinel /app
USER sentinel

# Default command executes the complete sample audit end-to-end
CMD ["python", "-m", "sentinel", "audit", "--input", "data/sample_calls.jsonl", "--policy", "policies/financial_voice_v1.json", "--output", "/app/out/sample_audit_report.json"]
