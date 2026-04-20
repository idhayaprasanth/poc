from __future__ import annotations

import json
import time
from typing import Any

import httpx

from security_poc.config import settings


class GeminiClient:
    def __init__(self) -> None:
        self.base_url = settings.gemini_base_url.rstrip("/")
        self.model = settings.gemini_model
        self.api_key = settings.gemini_api_key

    def analyze_assets_batch(self, payloads: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not self.api_key:
            raise RuntimeError("GEMINI_API_KEY is not set")

        prompt = (
            "You are a security analyst. Analyze each asset independently and return JSON only. "
            "Output must be a JSON array. Each item must contain keys: "
            "asset_id, overall_risk_score, risk_level, priority_actions, "
            "tool_specific_guidance, executive_summary, confidence. "
            f"Input payloads: {json.dumps(payloads)}"
        )

        url = f"{self.base_url}/v1beta/models/{self.model}:generateContent?key={self.api_key}"
        body = {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"responseMimeType": "application/json"},
        }
        max_attempts = 5
        backoff_seconds = 2
        data: dict[str, Any] | None = None
        last_error: Exception | None = None

        with httpx.Client(timeout=60.0) as client:
            for attempt in range(1, max_attempts + 1):
                try:
                    response = client.post(url, json=body)
                    response.raise_for_status()
                    data = response.json()
                    break
                except httpx.HTTPStatusError as exc:
                    last_error = exc
                    status = exc.response.status_code
                    if status not in {429, 500, 502, 503, 504} or attempt == max_attempts:
                        raise
                    time.sleep(backoff_seconds * attempt)
                except httpx.RequestError as exc:
                    last_error = exc
                    if attempt == max_attempts:
                        raise
                    time.sleep(backoff_seconds * attempt)

        if data is None:
            if last_error is not None:
                raise last_error
            raise RuntimeError("Gemini API call failed without response data.")

        text = (
            data.get("candidates", [{}])[0]
            .get("content", {})
            .get("parts", [{}])[0]
            .get("text", "{}")
        )
        clean_text = text.strip()
        if clean_text.startswith("```"):
            clean_text = clean_text.strip("`")
            clean_text = clean_text.replace("json", "", 1).strip()
        parsed = self._parse_json_payload(clean_text)
        if isinstance(parsed, dict) and "assets" in parsed and isinstance(parsed["assets"], list):
            parsed = parsed["assets"]
        if isinstance(parsed, dict):
            return [parsed]
        return parsed

    @staticmethod
    def _parse_json_payload(text: str) -> Any:
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            # Try extracting first JSON object/array if model adds prose.
            start_idx = -1
            for marker in ("[", "{"):
                idx = text.find(marker)
                if idx != -1 and (start_idx == -1 or idx < start_idx):
                    start_idx = idx
            if start_idx == -1:
                raise
            clipped = text[start_idx:]
            # Attempt to end at last matching JSON closer.
            end_candidates = [clipped.rfind("]"), clipped.rfind("}")]
            end_idx = max(end_candidates)
            if end_idx == -1:
                raise
            clipped = clipped[: end_idx + 1]
            return json.loads(clipped)
