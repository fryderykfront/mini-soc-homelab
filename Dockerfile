FROM python:3.11-slim

WORKDIR /app

RUN pip install --no-cache-dir uv

COPY pyproject.toml README.md ./
COPY src ./src
COPY configs ./configs
COPY scenarios ./scenarios
COPY scripts ./scripts

RUN uv pip install --system --no-cache .

RUN mkdir -p /app/data /app/reports

EXPOSE 8090

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/health')" || exit 1

CMD ["mini-soc", "serve", "--host", "0.0.0.0", "--port", "8090"]
