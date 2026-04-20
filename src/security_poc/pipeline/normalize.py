from __future__ import annotations

import pandas as pd


CANONICAL_FINDING_COLUMNS = [
    "finding_id",
    "asset_id",
    "source_tool",
    "severity",
    "cvss",
    "cve",
    "title",
    "status",
    "first_seen",
    "last_seen",
    "remediation",
]


DEFAULT_MAPPINGS = {
    "Tenable": {
        "asset_id": "Asset ID",
        "finding_id": "Plugin ID",
        "severity": "Severity",
        "cvss": "CVSS",
        "cve": "CVE",
        "title": "Name",
        "status": "State",
        "first_seen": "First Seen",
        "last_seen": "Last Seen",
        "remediation": "Solution",
    },
    "BigFix": {
        "asset_id": "Asset ID",
        "finding_id": "Fixlet ID",
        "severity": "Severity",
        "cvss": "CVSS",
        "cve": "CVE",
        "title": "Fixlet Name",
        "status": "Status",
        "first_seen": "First Seen",
        "last_seen": "Last Seen",
        "remediation": "Action",
    },
    "Splunk": {
        "asset_id": "Asset ID",
        "finding_id": "Event ID",
        "severity": "Severity",
        "cvss": "Risk Score",
        "cve": "CVE",
        "title": "Rule Name",
        "status": "Status",
        "first_seen": "First Seen",
        "last_seen": "Last Seen",
        "remediation": "Recommendation",
    },
    "Defender": {
        "asset_id": "Asset ID",
        "finding_id": "Alert ID",
        "severity": "Severity",
        "cvss": "CVSS",
        "cve": "CVE",
        "title": "Title",
        "status": "Status",
        "first_seen": "First Seen",
        "last_seen": "Last Seen",
        "remediation": "Remediation",
    },
}


def _safe_col(df: pd.DataFrame, col: str, default: str = "") -> pd.Series:
    return df[col] if col in df.columns else pd.Series([default] * len(df))


def normalize_findings(df: pd.DataFrame, source_tool: str) -> pd.DataFrame:
    mapping = DEFAULT_MAPPINGS[source_tool]
    out = pd.DataFrame(
        {
            "finding_id": _safe_col(df, mapping["finding_id"]).astype(str),
            "asset_id": _safe_col(df, mapping["asset_id"]).astype(str),
            "source_tool": source_tool,
            "severity": _safe_col(df, mapping["severity"]).astype(str),
            "cvss": pd.to_numeric(_safe_col(df, mapping["cvss"], 0), errors="coerce").fillna(0),
            "cve": _safe_col(df, mapping["cve"]).astype(str).replace({"": None, "nan": None}),
            "title": _safe_col(df, mapping["title"]).astype(str),
            "status": _safe_col(df, mapping["status"], "open").astype(str),
            "first_seen": pd.to_datetime(_safe_col(df, mapping["first_seen"], ""), errors="coerce"),
            "last_seen": pd.to_datetime(_safe_col(df, mapping["last_seen"], ""), errors="coerce"),
            "remediation": _safe_col(df, mapping["remediation"]).astype(str).replace({"": None, "nan": None}),
        }
    )
    return out[CANONICAL_FINDING_COLUMNS]
