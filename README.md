# Security AI POC (Python + Dash + Gemini)

This project provides a production-minded scaffold for analyzing exported security CSVs from:

- Tenable
- IBM BigFix
- Splunk
- Microsoft Defender

It normalizes findings into a canonical schema, merges data at the asset level, computes a deterministic risk baseline, optionally enriches with Gemini, and exposes results for dashboarding.

## Quick Start

1. Create and activate a virtual environment.
2. Install dependencies:
   - `pip install -e .`
3. Configure environment values:
   - Copy `.env.example` to `.env`
   - Set `ENABLE_AI=true` and add `GEMINI_API_KEY` (AI analysis is required before dashboard display)
4. Put CSV exports under `data/raw/`:
   - `tenable.csv`, `bigfix.csv`, `splunk.csv`, `defender.csv`
5. Run pipeline:
   - `python -m security_poc.jobs.run_pipeline`
6. Start API:
   - `uvicorn security_poc.api.main:app --reload`
7. Start Dash:
   - `python -m security_poc.dashboard.app`

Recommended single command:

- `python -m security_poc.driver`

## Architecture

- `security_poc.pipeline`: ingestion, normalization, merge, risk scoring
- `security_poc.ai`: Gemini request/response and payload orchestration
- `security_poc.store`: DuckDB persistence and query helpers
- `security_poc.api`: FastAPI endpoints for dashboard consumption
- `security_poc.dashboard`: Dash frontend shell

## Notes

- Normalizers currently use sensible default column mappings; update them to your exact exported schemas.
- AI enrichment can be toggled off for offline tests.
- All AI responses are schema-validated before storage.
