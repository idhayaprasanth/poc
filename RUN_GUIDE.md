# Run Guide (Windows + PowerShell)

## 1) Open project folder

```powershell
cd "e:\cursor poc"
```

## 2) Create virtual environment

```powershell
python -m venv .venv
```

## 3) Activate virtual environment

```powershell
.\.venv\Scripts\Activate.ps1
```

If script execution is blocked:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

## 4) Install dependencies

```powershell
python -m pip install --upgrade pip
pip install -e .
```

## 5) Create environment file

Copy the template and edit values:

```powershell
Copy-Item ".env.example" ".env"
```

Set required values in `.env`:

- `ENABLE_AI=true`
- `GEMINI_API_KEY=<your_api_key>`
- Optional tuning:
  - `MAX_FINDINGS_PER_ASSET=25`
  - `MAX_ASSETS_PER_BATCH=20`

## 6) Prepare input CSV files

Single-row sample files are already created:

- `data/raw/tenable.csv`
- `data/raw/bigfix.csv`
- `data/raw/splunk.csv`
- `data/raw/defender.csv`

Replace these with your real exports when ready (keep same headers or update mappings).

## 7) One-command run (recommended)

Run everything using the driver:

```powershell
python -m security_poc.driver
```

This will:

1. Run ingestion + normalization + merge + AI analysis pipeline
2. Start FastAPI on `http://127.0.0.1:8000`
3. Start Dash on `http://127.0.0.1:8050`

Press `Ctrl+C` once in the driver terminal to stop both services.

## 8) Manual run (optional)

If you prefer running components separately:

### Run pipeline

```powershell
python -m security_poc.jobs.run_pipeline
```

Expected result:

- CSV data normalized and merged.
- AI batch analysis executed.
- DuckDB updated at `data/security_poc.duckdb`.

### Start API server

```powershell
uvicorn security_poc.api.main:app --reload
```

API endpoints:

- `http://127.0.0.1:8000/health`
- `http://127.0.0.1:8000/assets`
- `http://127.0.0.1:8000/assets/{asset_id}`

### Start Dash dashboard

Open another PowerShell with venv activated and run:

```powershell
python -m security_poc.dashboard.app
```

Dashboard URL:

- `http://127.0.0.1:8050`

## 9) Re-run cycle when new data arrives

1. Replace CSVs in `data/raw/`.
2. Run pipeline again:
   - `python -m security_poc.jobs.run_pipeline`
3. Refresh API/dashboard.

The dashboard shows only assets that completed AI analysis.
