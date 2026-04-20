from __future__ import annotations

import json
import time
from typing import Any

import httpx
from pydantic import ValidationError

from security_poc.ai.gemini_client import GeminiClient
from security_poc.config import settings
from security_poc.schemas import AssetAIInsight


def run_ai_enrichment(payloads: list[dict]) -> list[dict]:
    if not settings.enable_ai:
        raise RuntimeError("AI enrichment is required. Set ENABLE_AI=true.")

    client = GeminiClient()
    results: list[dict] = []
    batch_size = max(1, settings.max_assets_per_batch)

    for i in range(0, len(payloads), batch_size):
        batch = payloads[i : i + batch_size]
        _process_batch(client, batch, results)

    return results


def _process_batch(client: GeminiClient, batch: list[dict], results: list[dict]) -> None:
    try:
        raw_items = client.analyze_assets_batch(batch)
        for raw in raw_items:
            normalized = _normalize_ai_item(raw)
            insight = AssetAIInsight.model_validate(normalized)
            results.append(
                {
                    "asset_id": insight.asset_id,
                    "overall_risk_score": insight.overall_risk_score,
                    "risk_level": insight.risk_level,
                    "payload_json": json.dumps(insight.model_dump()),
                }
            )
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 429 and len(batch) > 1:
            # Adaptive split to stay under rate/token limits.
            midpoint = len(batch) // 2
            left, right = batch[:midpoint], batch[midpoint:]
            print(f"[AI] 429 on batch size {len(batch)}. Splitting into {len(left)} + {len(right)}.")
            time.sleep(2)
            _process_batch(client, left, results)
            _process_batch(client, right, results)
            return
        print(f"[AI] request failed: {exc}")
    except (ValidationError, ValueError, RuntimeError) as exc:
        # Keep pipeline resilient per batch; failed batch can be retried.
        print(f"[AI] batch failed validation/request: {exc}")


def _normalize_ai_item(raw: dict[str, Any]) -> dict[str, Any]:
    item = dict(raw)

    item["risk_level"] = _normalize_risk_level(item.get("risk_level"))
    item["overall_risk_score"] = _normalize_score(item.get("overall_risk_score"))
    item["confidence"] = _normalize_confidence(item.get("confidence"))
    item["priority_actions"] = _normalize_priority_actions(item.get("priority_actions"))

    guidance = item.get("tool_specific_guidance")
    if not isinstance(guidance, dict):
        guidance = {}
    for tool in ("Tenable", "BigFix", "Splunk", "Defender"):
        val = guidance.get(tool, [])
        if isinstance(val, str):
            guidance[tool] = [val]
        elif isinstance(val, list):
            guidance[tool] = [str(v) for v in val]
        else:
            guidance[tool] = []
    item["tool_specific_guidance"] = guidance

    if not item.get("executive_summary"):
        item["executive_summary"] = "AI summary unavailable."
    return item


def _normalize_risk_level(value: Any) -> str:
    text = str(value or "Medium").strip().lower()
    mapping = {
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
    }
    return mapping.get(text, "Medium")


def _normalize_score(value: Any) -> int:
    try:
        number = int(float(value))
    except (TypeError, ValueError):
        number = 50
    return max(0, min(100, number))


def _normalize_confidence(value: Any) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        number = 0.5
    return max(0.0, min(1.0, number))


def _normalize_priority_actions(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    normalized: list[dict[str, Any]] = []
    for idx, action in enumerate(value, start=1):
        if not isinstance(action, dict):
            continue
        normalized.append(
            {
                "rank": int(action.get("rank", idx)),
                "issue": str(action.get("issue", "Unspecified issue")),
                "why_critical": str(action.get("why_critical", "High potential impact.")),
                "recommended_fix": str(action.get("recommended_fix", "Review and remediate based on source findings.")),
                "source_tool": str(action.get("source_tool", "Tenable")),
                "eta_category": _normalize_eta(action.get("eta_category")),
            }
        )
    return normalized


def _normalize_eta(value: Any) -> str:
    text = str(value or "").strip().lower()
    if text == "quick":
        return "Quick"
    if text == "strategic":
        return "Strategic"
    return "Planned"
