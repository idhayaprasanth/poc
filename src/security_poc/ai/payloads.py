from __future__ import annotations

import pandas as pd

from security_poc.config import settings


def build_asset_payloads(findings: pd.DataFrame, asset_summary: pd.DataFrame) -> list[dict]:
    payloads: list[dict] = []
    top_n = settings.max_findings_per_asset

    for _, asset in asset_summary.iterrows():
        asset_id = asset["asset_id"]
        subset = findings[findings["asset_id"] == asset_id].copy()
        subset = subset.sort_values(by=["cvss"], ascending=False).head(top_n)

        payloads.append(
            {
                "asset_id": asset_id,
                "asset_context": {
                    "finding_count": int(asset["finding_count"]),
                    "tool_count": int(asset["tool_count"]),
                    "open_count": int(asset["open_count"]),
                },
                "findings": subset[
                    ["source_tool", "finding_id", "severity", "cvss", "cve", "title", "status", "remediation"]
                ].fillna("").to_dict(orient="records"),
            }
        )

    return payloads
