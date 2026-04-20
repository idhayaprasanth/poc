from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


SourceTool = Literal["Tenable", "BigFix", "Splunk", "Defender"]
RiskLevel = Literal["Critical", "High", "Medium", "Low"]


class Finding(BaseModel):
    finding_id: str
    asset_id: str
    source_tool: SourceTool
    severity: str
    cvss: float = 0.0
    cve: str | None = None
    title: str
    status: str = "open"
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    remediation: str | None = None


class AssetProfile(BaseModel):
    asset_id: str
    hostname: str | None = None
    ip: str | None = None
    os: str | None = None
    business_unit: str | None = None
    owner: str | None = None
    criticality: int = Field(ge=1, le=5, default=3)


class PriorityAction(BaseModel):
    rank: int
    issue: str
    why_critical: str
    recommended_fix: str
    source_tool: str
    eta_category: Literal["Quick", "Planned", "Strategic"]


class AssetAIInsight(BaseModel):
    asset_id: str
    overall_risk_score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    priority_actions: list[PriorityAction]
    tool_specific_guidance: dict[str, list[str]]
    executive_summary: str
    confidence: float = Field(ge=0.0, le=1.0)


class AssetRiskSnapshot(BaseModel):
    asset_id: str
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    weighted_score: float
    risk_level: RiskLevel
    top_issue_titles: list[str]
