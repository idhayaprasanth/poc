from __future__ import annotations

import subprocess
import sys
import time

from security_poc.jobs.run_pipeline import run as run_pipeline


def main() -> None:
    print("Starting Security AI driver...")
    print("Step 1/3: Running ingestion + AI pipeline")
    run_pipeline()

    print("Step 2/3: Starting FastAPI server on http://127.0.0.1:8000")
    api_proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "security_poc.api.main:app", "--host", "127.0.0.1", "--port", "8000"]
    )

    print("Step 3/3: Starting Dash server on http://127.0.0.1:8050")
    dash_proc = subprocess.Popen([sys.executable, "-m", "security_poc.dashboard.app"])

    print("Services started. Press Ctrl+C to stop both.")

    try:
        while True:
            # Keep driver alive while both child processes run.
            if api_proc.poll() is not None:
                raise RuntimeError("FastAPI process exited unexpectedly.")
            if dash_proc.poll() is not None:
                raise RuntimeError("Dash process exited unexpectedly.")
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping services...")
    finally:
        for proc in (api_proc, dash_proc):
            if proc.poll() is None:
                proc.terminate()
        for proc in (api_proc, dash_proc):
            if proc.poll() is None:
                proc.kill()
        print("Driver stopped.")


if __name__ == "__main__":
    main()
