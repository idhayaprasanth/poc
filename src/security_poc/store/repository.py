from __future__ import annotations

from pathlib import Path

import duckdb
import pandas as pd

from security_poc.config import settings


class Repository:
    def __init__(self, db_path: str | None = None, read_only: bool = False) -> None:
        self.db_path = db_path or settings.db_path
        self.read_only = read_only
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = duckdb.connect(self.db_path, read_only=self.read_only)
        if not self.read_only:
            self._init_schema()

    def _init_schema(self) -> None:
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS findings (
                finding_id VARCHAR,
                asset_id VARCHAR,
                source_tool VARCHAR,
                severity VARCHAR,
                cvss DOUBLE,
                cve VARCHAR,
                title VARCHAR,
                status VARCHAR,
                first_seen TIMESTAMP,
                last_seen TIMESTAMP,
                remediation VARCHAR
            );
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS asset_profiles (
                asset_id VARCHAR,
                hostname VARCHAR,
                ip VARCHAR,
                os VARCHAR,
                business_unit VARCHAR,
                owner VARCHAR,
                criticality INTEGER
            );
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS asset_risk_snapshot (
                asset_id VARCHAR,
                overall_risk_score INTEGER,
                risk_level VARCHAR,
                created_at TIMESTAMP DEFAULT NOW()
            );
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS asset_ai_insight (
                asset_id VARCHAR,
                overall_risk_score INTEGER,
                risk_level VARCHAR,
                payload_json JSON,
                created_at TIMESTAMP DEFAULT NOW()
            );
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ai_analysis_cache (
                asset_id VARCHAR PRIMARY KEY,
                payload_hash VARCHAR,
                overall_risk_score INTEGER,
                risk_level VARCHAR,
                payload_json JSON,
                updated_at TIMESTAMP DEFAULT NOW()
            );
            """
        )

    def replace_table(self, table_name: str, df: pd.DataFrame) -> None:
        self.conn.execute(f"DELETE FROM {table_name}")
        self.conn.register("df_tmp", df)
        insert_columns = ", ".join(df.columns)
        self.conn.execute(f"INSERT INTO {table_name} ({insert_columns}) SELECT * FROM df_tmp")
        self.conn.unregister("df_tmp")

    def close(self) -> None:
        self.conn.close()

    def ping(self) -> bool:
        try:
            self.conn.execute("SELECT 1")
            return True
        except Exception:
            return False

    def fetch_assets(self) -> pd.DataFrame:
        return self.conn.execute(
            """
            SELECT s.asset_id, s.overall_risk_score, s.risk_level, p.hostname, p.ip, p.os, p.business_unit, p.owner, p.criticality
            FROM asset_risk_snapshot s
            LEFT JOIN asset_profiles p USING (asset_id)
            ORDER BY overall_risk_score DESC
            """
        ).df()

    def fetch_asset_detail(self, asset_id: str) -> dict:
        risk_df = self.conn.execute(
            "SELECT * FROM asset_risk_snapshot WHERE asset_id = ?", [asset_id]
        ).df()
        findings_df = self.conn.execute(
            "SELECT * FROM findings WHERE asset_id = ? ORDER BY cvss DESC, severity DESC LIMIT 50", [asset_id]
        ).df()
        insight_df = self.conn.execute(
            "SELECT payload_json, created_at FROM asset_ai_insight WHERE asset_id = ? ORDER BY created_at DESC LIMIT 1",
            [asset_id],
        ).df()

        return {
            "risk": risk_df.to_dict(orient="records"),
            "findings": findings_df.to_dict(orient="records"),
            "ai_insight": insight_df.to_dict(orient="records"),
        }

    def fetch_ai_cache(self, asset_ids: list[str]) -> pd.DataFrame:
        if not asset_ids:
            return pd.DataFrame(
                columns=[
                    "asset_id",
                    "payload_hash",
                    "overall_risk_score",
                    "risk_level",
                    "payload_json",
                    "updated_at",
                ]
            )
        placeholders = ", ".join(["?"] * len(asset_ids))
        query = (
            "SELECT asset_id, payload_hash, overall_risk_score, risk_level, payload_json, updated_at "
            f"FROM ai_analysis_cache WHERE asset_id IN ({placeholders})"
        )
        return self.conn.execute(query, asset_ids).df()

    def upsert_ai_cache(self, rows: pd.DataFrame) -> None:
        if rows.empty:
            return

        required_columns = [
            "asset_id",
            "payload_hash",
            "overall_risk_score",
            "risk_level",
            "payload_json",
        ]
        normalized = rows[required_columns].copy()
        asset_ids = normalized["asset_id"].astype(str).tolist()

        placeholders = ", ".join(["?"] * len(asset_ids))
        self.conn.execute(f"DELETE FROM ai_analysis_cache WHERE asset_id IN ({placeholders})", asset_ids)
        self.conn.register("ai_cache_tmp", normalized)
        self.conn.execute(
            """
            INSERT INTO ai_analysis_cache (asset_id, payload_hash, overall_risk_score, risk_level, payload_json)
            SELECT asset_id, payload_hash, overall_risk_score, risk_level, payload_json
            FROM ai_cache_tmp
            """
        )
        self.conn.unregister("ai_cache_tmp")
