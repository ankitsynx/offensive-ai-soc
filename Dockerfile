FROM python:3.12-slim

WORKDIR /app
ENV AI_SOC_CONTENT_DIR=/app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY config ./config
COPY detections ./detections
COPY playbooks ./playbooks
COPY sample_data ./sample_data

RUN pip install --no-cache-dir ".[api,postgres,qdrant]"

EXPOSE 8000

CMD ["ai-soc", "serve", "--host", "0.0.0.0", "--port", "8000"]
