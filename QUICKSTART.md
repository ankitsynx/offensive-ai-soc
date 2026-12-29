# Quickstart Guide

Run `offensive-ai-soc` locally in seconds with zero external API keys, or launch the full self-hosted stack with Docker Compose.

## 1. Local Python CLI & Replay (Zero Infra)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,api]"

# Validate all community detections, playbooks, and connectors
python scripts/validate_content.py

# Replay a multi-stage synthetic attack through Collector -> Detector -> Supreme Agent -> Policy Gate
ai-soc replay sample_data/multi_stage_replay.jsonl --with-agent --execute-playbooks

# Run the reproducible evaluation suite (asserts 100% recall & 0 policy violations)
ai-soc eval
```

## 2. Live Case Management Console (FastAPI + React)

Terminal 1 (API):
```bash
ai-soc serve --host 127.0.0.1 --port 8000
```

Terminal 2 (Web UI):
```bash
cd web
npm install
npm run dev
```
Open `http://127.0.0.1:5173` to inspect correlated incidents, review Supreme Agent briefings, approve/deny `T2`/`T3` actions, roll back `T1` actions, submit TP/FP feedback, and inspect the audit log.

## 3. Full Self-Hosted Stack (Docker Compose)

Includes **PostgreSQL + `pgvector`**, **Qdrant**, **FastAPI**, **React Web UI**, and an optional local **Ollama** profile:

```bash
cp .env.example .env
docker compose up --build

# Or include local Ollama:
AI_SOC_LLM_PROVIDER=ollama docker compose --profile ollama up --build
```

## API access (required)

Set `POSTGRES_PASSWORD` and `AI_SOC_API_TOKENS` before starting (see `.env.example`).
Without tokens, every API route except `/api/health` returns 401. The web console
asks for a token on first load. Ports are bound to 127.0.0.1; put TLS in front
before exposing any of them.
