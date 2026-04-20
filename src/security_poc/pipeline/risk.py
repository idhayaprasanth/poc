from __future__ import annotations

import pandas as pd


def build_asset_finding_summary(findings: pd.DataFrame) -> pd.DataFrame:
    """
    Build non-risk aggregate context per asset.
    Risk decisions are intentionally delegated only to the AI model.
    """
    return findings.groupby("asset_id", as_index=False).agg(
        finding_count=("finding_id", "count"),
        tool_count=("source_tool", "nunique"),
        open_count=("status", lambda s: (s.astype(str).str.lower() == "open").sum()),
    )
