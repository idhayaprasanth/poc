from __future__ import annotations

from pathlib import Path

import pandas as pd

from security_poc.config import settings


def _csv_path(file_name: str) -> Path:
    return Path(settings.data_raw_dir) / file_name


def read_raw_csv(file_name: str) -> pd.DataFrame:
    path = _csv_path(file_name)
    if not path.exists():
        raise FileNotFoundError(f"Missing CSV file: {path}")
    return pd.read_csv(path)


def read_all_sources() -> dict[str, pd.DataFrame]:
    return {
        "Tenable": read_raw_csv("tenable.csv"),
        "BigFix": read_raw_csv("bigfix.csv"),
        "Splunk": read_raw_csv("splunk.csv"),
        "Defender": read_raw_csv("defender.csv"),
    }
