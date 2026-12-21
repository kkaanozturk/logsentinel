FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY logsentinel ./logsentinel
RUN pip install --no-cache-dir . && useradd -m -u 10001 sentinel
USER sentinel
ENTRYPOINT ["logsentinel"]
