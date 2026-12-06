FROM mcr.microsoft.com/playwright/python:v1.50.0-noble

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_LINK_MODE=copy

WORKDIR /app

RUN pip install --no-cache-dir uv

COPY pyproject.toml README.md ./
COPY src ./src
COPY samples ./samples

RUN uv sync --no-dev --no-editable

RUN mkdir -p /app/data/downloads /app/data/screenshots

ENTRYPOINT ["uv", "run", "--no-sync", "browser-toolkit"]
CMD ["--help"]
