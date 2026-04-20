# Security AI POC - Complete Architecture Guide

This guide explains the entire project from scratch for a new engineer.  
It covers:

- What problem this system solves
- How data moves through the system
- Folder and file-by-file responsibility
- Runtime flow (driver, API, dashboard)
- Database schema and AI gating behavior
- How to extend the project safely

---

## 1) Project Purpose

This project analyzes security findings from multiple tools and creates a single, asset-level risk view.

Current source tools:

- Tenable
- IBM BigFix
- Splunk
- Microsoft Defender

Current ingestion mode:

- CSV exports per tool (POC mode)

Future ingestion mode:

- Direct API connectors per tool (production mode)

Core design rule:

- **AI-first risk decisioning**: dashboard shows data only after AI analysis is completed.

---

## 2) End-to-End Architecture (Simple View)

```mermaid
flowchart LR
    A[CSV files in data/raw] --> B[Ingestion & Normalize]
    B --> C[Merge by asset_id + dedupe findings]
    C --> D[Build asset AI payloads]
    D --> E[Gemini batch analysis]
    E --> F[Validate + normalize AI response]
    F --> G[Persist in DuckDB]
    G --> H[FastAPI endpoints]
    G --> I[Dash dashboard]
```

---

## 3) Runtime Components

### 3.1 Driver

- Entry point: `python -m security_poc.driver`
- File: `src/security_poc/driver.py`
- Responsibilities:
  - Run pipeline first (`jobs/run_pipeline.py`)
  - If successful, start FastAPI server
  - Start Dash app
  - Keep both services alive in one terminal

### 3.2 Pipeline Job

- File: `src/security_poc/jobs/run_pipeline.py`
- Responsibilities:
  - Read all CSV sources
  - Normalize to canonical schema
  - Merge and deduplicate findings
  - Build AI payloads per asset
  - Call AI enrichment in batches
  - Publish only AI-validated assets to DB

### 3.3 API Service

- File: `src/security_poc/api/main.py`
- Endpoints:
  - `/health`
  - `/assets`
  - `/assets/{asset_id}`
- Reads all serving data from DuckDB via repository layer

### 3.4 Dashboard Service

- File: `src/security_poc/dashboard/app.py`
- Displays:
  - Asset risk distribution
  - Asset counts and filtered view by risk level

---

## 4) Folder Structure and Explanation

```text
e:\cursor poc
|-- .env.example
|-- pyproject.toml
|-- README.md
|-- RUN_GUIDE.md
|-- ARCHITECTURE_PLAN.md
|-- data/
|   |-- raw/
|   |   |-- tenable.csv
|   |   |-- bigfix.csv
|   |   |-- splunk.csv
|   |   `-- defender.csv
|   `-- security_poc.duckdb
`-- src/
    `-- security_poc/
        |-- config.py
        |-- schemas.py
        |-- driver.py
        |-- pipeline/
        |   |-- io.py
        |   |-- normalize.py
        |   |-- merge.py
        |   `-- risk.py
        |-- ai/
        |   |-- payloads.py
        |   |-- gemini_client.py
        |   `-- orchestrator.py
        |-- store/
        |   `-- repository.py
        |-- api/
        |   `-- main.py
        |-- dashboard/
        |   `-- app.py
        `-- jobs/
            `-- run_pipeline.py
```

### Root-level files

- `pyproject.toml`: package metadata + dependencies
- `.env.example`: environment variable template
- `README.md`: quickstart and high-level notes
- `RUN_GUIDE.md`: step-by-step execution on Windows
- `ARCHITECTURE_PLAN.md`: this detailed architecture guide

### `data/`

- `data/raw/`: source CSV drop zone
- `data/security_poc.duckdb`: runtime database file

### `src/security_poc/config.py`

- Central environment/config loader using `pydantic-settings`
- Defines:
  - `ENABLE_AI`
  - `GEMINI_*`
  - `MAX_FINDINGS_PER_ASSET`
  - `MAX_ASSETS_PER_BATCH`
  - `DB_PATH`, `DATA_RAW_DIR`

### `src/security_poc/schemas.py`

- Pydantic models for structured data contracts:
  - findings
  - assets
  - AI insight response objects

### `src/security_poc/pipeline/`

- `io.py`: reads source CSV files
- `normalize.py`: source-to-canonical field mapping
- `merge.py`: merge + dedupe + base asset profile creation
- `risk.py`: non-AI operational summary used as AI context input (not local risk decision)

### `src/security_poc/ai/`

- `payloads.py`: builds token-aware per-asset payloads
- `gemini_client.py`: HTTP call to Gemini with retry and response parsing
- `orchestrator.py`: batch orchestration, adaptive handling, normalization, schema validation

### `src/security_poc/store/repository.py`

- DuckDB schema creation and read/write helper methods
- Owns table replacement and query methods used by API/dashboard

### `src/security_poc/api/main.py`

- FastAPI app for programmatic access by frontend or integrations

### `src/security_poc/dashboard/app.py`

- Dash UI for visualization of risk output

### `src/security_poc/jobs/run_pipeline.py`

- Main orchestration script for ingestion-to-persistence workflow

### `src/security_poc/driver.py`

- One-command runner for pipeline + API + dashboard

---

## 5) Data Model Overview

### 5.1 Canonical finding model

Every source row is converted to common fields:

- `finding_id`
- `asset_id`
- `source_tool`
- `severity`
- `cvss`
- `cve`
- `title`
- `status`
- `first_seen`
- `last_seen`
- `remediation`

### 5.2 AI insight model

AI returns (per asset):

- `asset_id`
- `overall_risk_score` (0-100)
- `risk_level` (`Critical`, `High`, `Medium`, `Low`)
- `priority_actions[]`
- `tool_specific_guidance{}`
- `executive_summary`
- `confidence`

---

## 6) Database Tables (DuckDB)

Managed in `store/repository.py`.

- `findings`: canonical normalized findings
- `asset_profiles`: per-asset profile data (POC defaults now, extensible)
- `asset_risk_snapshot`: AI-decided risk score and level for current run
- `asset_ai_insight`: full JSON insight payload from AI for traceability

Important implementation detail:

- Inserts are column-explicit to support table defaults (for example `created_at`).

---

## 7) End-to-End Data Flow (Detailed)

```mermaid
sequenceDiagram
    participant U as User
    participant D as Driver
    participant P as Pipeline Job
    participant A as AI Orchestrator
    participant G as Gemini API
    participant DB as DuckDB
    participant API as FastAPI
    participant UI as Dash

    U->>D: python -m security_poc.driver
    D->>P: run_pipeline()
    P->>P: read CSV files
    P->>P: normalize + merge + dedupe
    P->>A: run_ai_enrichment(payloads)
    A->>G: batch analyze assets
    G-->>A: JSON insights
    A->>A: normalize + schema validate
    A-->>P: validated AI rows
    P->>DB: write findings/assets/risk/insights
    D->>API: start service
    D->>UI: start dashboard
    API->>DB: query assets/details
    UI->>DB: query risk summary data
```

---

## 8) AI Gating Rules (Critical Behavior)

This project intentionally blocks non-AI data from being displayed.

- If AI is disabled: pipeline fails fast.
- If AI returns no valid insights: pipeline fails and no publish.
- If only some assets succeed: only those assets are written and visible.

Why this rule exists:

- The product requirement says risk must be AI-decided, not locally calculated.

---

## 9) Configuration and Tuning

Primary runtime controls (from `.env`):

- `ENABLE_AI=true`
- `GEMINI_API_KEY=...`
- `GEMINI_MODEL=...`
- `MAX_FINDINGS_PER_ASSET=25`
- `MAX_ASSETS_PER_BATCH=20`

Tuning guidance:

- Lower `MAX_ASSETS_PER_BATCH` if you hit 429 rate limit.
- Lower `MAX_FINDINGS_PER_ASSET` if prompt tokens are high.
- Keep batches moderate to reduce both failures and latency spikes.

---

## 10) Error Handling Strategy

Current protections:

- HTTP retries for transient Gemini failures
- JSON extraction fallback when model adds wrappers/prose
- AI output normalization before strict schema validation
- Batch-level resilience: one failed batch does not crash all processing

Common runtime failure classes:

- `429` from Gemini: quota/rate exceeded
- `503` from Gemini: temporary service outage
- schema mismatch: AI payload format drift
- CSV mapping mismatch: source headers changed

---

## 11) Request/Response Design for Frontend

API responds with dashboard-friendly structures:

- `GET /assets`: list-level risk table
- `GET /assets/{asset_id}`: risk snapshot + findings + latest AI insight

Dashboard dependency:

- Dashboard is a read-only consumer of DB state, not a business logic layer.

---

## 12) How New Developers Should Navigate the Code

Recommended reading order:

1. `driver.py`
2. `jobs/run_pipeline.py`
3. `pipeline/*`
4. `ai/payloads.py` -> `ai/orchestrator.py` -> `ai/gemini_client.py`
5. `store/repository.py`
6. `api/main.py` and `dashboard/app.py`

This sequence mirrors real runtime execution and is easiest to understand.

---

## 13) Production Upgrade Path

To move from POC to production:

1. Replace CSV readers with tool API connectors.
2. Add incremental ingestion (changed assets only).
3. Introduce queue workers (Celery/RQ) for scalable batch AI analysis.
4. Add metrics + centralized logs + alerting.
5. Add prompt versioning and output audit trails.
6. Add model fallback strategy and dead-letter retry handling.

---

## 14) Glossary (New Team Members)

- **Canonical schema**: one common field format across all source tools
- **Asset-level view**: unified security picture for one endpoint/server
- **AI gating**: publishing only data that AI successfully analyzed
- **Batching**: grouping multiple assets in one AI request
- **Snapshot**: current persisted risk state for a pipeline run

---

## 15) One-Line Summary

This project is an **AI-first security aggregation pipeline** where CSV findings are normalized and merged per asset, analyzed by Gemini in batches, persisted to DuckDB, and served to FastAPI + Dash for actionable risk visualization.
