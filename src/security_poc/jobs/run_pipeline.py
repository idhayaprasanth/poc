from __future__ import annotations

import hashlib
import json

import pandas as pd

from security_poc.ai.orchestrator import run_ai_enrichment
from security_poc.ai.payloads import build_asset_payloads
from security_poc.pipeline.io import read_all_sources
from security_poc.pipeline.merge import build_asset_profiles, merge_findings_by_asset
from security_poc.pipeline.normalize import normalize_findings
from security_poc.pipeline.risk import build_asset_finding_summary
from security_poc.store.repository import Repository


def _payload_hash(payload: dict) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def run() -> dict[str, int]:
    raw = read_all_sources()
    normalized = {tool: normalize_findings(df, tool) for tool, df in raw.items()}

    findings = merge_findings_by_asset(normalized)
    assets = build_asset_profiles(findings)
    asset_summary = build_asset_finding_summary(findings)

    payloads = build_asset_payloads(findings, asset_summary)
    repo = Repository()
    try:
        payload_index = {str(item["asset_id"]): item for item in payloads}
        payload_hashes = {asset_id: _payload_hash(payload) for asset_id, payload in payload_index.items()}
        cache_df = repo.fetch_ai_cache(list(payload_index.keys()))

        cached_rows: list[dict] = []
        pending_payloads: list[dict] = []
        for asset_id, payload in payload_index.items():
            payload_hash = payload_hashes[asset_id]
            matching = cache_df[
                (cache_df["asset_id"].astype(str) == asset_id)
                & (cache_df["payload_hash"].astype(str) == payload_hash)
            ]
            if not matching.empty:
                row = matching.iloc[0]
                cached_rows.append(
                    {
                        "asset_id": asset_id,
                        "overall_risk_score": int(row["overall_risk_score"]),
                        "risk_level": str(row["risk_level"]),
                        "payload_json": str(row["payload_json"]),
                        "payload_hash": payload_hash,
                    }
                )
            else:
                pending_payloads.append(payload)

        ai_rows = run_ai_enrichment(pending_payloads) if pending_payloads else []
        ai_df = pd.DataFrame(ai_rows)
        if not ai_df.empty:
            ai_df["asset_id"] = ai_df["asset_id"].astype(str)
            ai_df["payload_hash"] = ai_df["asset_id"].map(payload_hashes)

        cached_df = pd.DataFrame(cached_rows)
        combined_df = pd.concat([cached_df, ai_df], ignore_index=True, sort=False)
        if combined_df.empty:
            raise RuntimeError("No AI insights available from cache or Gemini. Dashboard data will not be updated.")

        # Gate display data on AI completion/cached availability for current ingestion.
        analyzed_asset_ids = set(combined_df["asset_id"].astype(str))
        filtered_findings = findings[findings["asset_id"].astype(str).isin(analyzed_asset_ids)].copy()
        filtered_assets = assets[assets["asset_id"].astype(str).isin(analyzed_asset_ids)].copy()
        risk_snapshot = combined_df[["asset_id", "overall_risk_score", "risk_level"]].copy()
        display_ai_df = combined_df[["asset_id", "overall_risk_score", "risk_level", "payload_json"]].copy()

        repo.replace_table("findings", filtered_findings)
        repo.replace_table("asset_profiles", filtered_assets)
        repo.replace_table("asset_risk_snapshot", risk_snapshot)
        repo.replace_table("asset_ai_insight", display_ai_df)
        if not ai_df.empty:
            repo.upsert_ai_cache(ai_df)
    finally:
        repo.close()

    stats = {
        "analyzed_assets": int(len(filtered_assets)),
        "findings": int(len(filtered_findings)),
        "ai_total": int(len(combined_df)),
        "ai_cached": int(len(cached_df)),
        "ai_new": int(len(ai_df)),
    }
    print(
        "Pipeline complete. "
        f"analyzed_assets={stats['analyzed_assets']} findings={stats['findings']} "
        f"ai_total={stats['ai_total']} ai_cached={stats['ai_cached']} ai_new={stats['ai_new']}"
    )
    return stats


if __name__ == "__main__":
    run()
