from __future__ import annotations

import pandas as pd


def merge_findings_by_asset(normalized: dict[str, pd.DataFrame]) -> pd.DataFrame:
    combined = pd.concat(normalized.values(), ignore_index=True)
    combined = combined.dropna(subset=["asset_id", "finding_id", "title"])
    dedup_cols = ["asset_id", "source_tool", "finding_id", "cve", "title"]
    return combined.drop_duplicates(subset=dedup_cols, keep="last")


def build_asset_profiles(findings: pd.DataFrame) -> pd.DataFrame:
    # POC fallback profile when no CMDB/asset inventory exists yet.
    assets = findings[["asset_id"]].drop_duplicates().copy()
    assets["hostname"] = None
    assets["ip"] = None
    assets["os"] = None
    assets["business_unit"] = None
    assets["owner"] = None
    assets["criticality"] = 3
    return assets
