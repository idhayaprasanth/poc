from __future__ import annotations

import json

import pandas as pd
from dash import Dash, Input, Output, State, dcc, html, dash_table
import plotly.express as px

from security_poc.store.repository import Repository

repo = Repository(read_only=True)
app = Dash(__name__)
app.title = "Security AI Dashboard"


def load_assets() -> pd.DataFrame:
    try:
        return repo.fetch_assets()
    except Exception:
        return pd.DataFrame(
            columns=[
                "asset_id",
                "risk_level",
                "overall_risk_score",
                "hostname",
                "ip",
                "os",
                "business_unit",
                "owner",
                "criticality",
            ]
        )


def _safe_int(value: object) -> int:
    try:
        return int(value)
    except Exception:
        return 0


def _as_chat_ui(history: list[dict]) -> list[html.Div]:
    if not history:
        return [html.Div("No conversation yet. Ask about risk, remediation, or a specific asset.")]
    items: list[html.Div] = []
    for message in history:
        role = message.get("role", "assistant")
        text = message.get("text", "")
        prefix = "You" if role == "user" else "Assistant"
        items.append(
            html.Div(
                f"{prefix}: {text}",
                style={"marginBottom": "8px", "whiteSpace": "pre-wrap"},
            )
        )
    return items


def _build_chat_response(question: str, selected_asset: str | None) -> str:
    assets = load_assets()
    lowered = question.lower()
    if assets.empty:
        return "No asset data is available yet. Run the pipeline first."

    if "high" in lowered and "risk" in lowered:
        high_df = assets[assets["risk_level"].astype(str).str.lower() == "high"].copy()
        if high_df.empty:
            return "There are currently no high-risk assets."
        top = high_df.sort_values("overall_risk_score", ascending=False).head(5)
        lines = [f"- {row.asset_id} ({row.hostname}) risk={row.overall_risk_score}" for row in top.itertuples()]
        return "Top high-risk assets:\n" + "\n".join(lines)

    if "remediation" in lowered or "patch" in lowered or "fix" in lowered:
        target = selected_asset
        if not target and not assets.empty:
            target = str(assets.iloc[0]["asset_id"])
        if not target:
            return "Select an asset first so I can provide remediation details."
        detail = repo.fetch_asset_detail(target)
        findings = pd.DataFrame(detail.get("findings", []))
        if findings.empty:
            return f"No findings found for {target}."
        open_findings = findings[findings["status"].astype(str).str.lower().isin(["open", "missing", "pending"])]
        subset = open_findings if not open_findings.empty else findings
        subset = subset.head(5)
        lines = [f"- {row.title}: {row.remediation}" for row in subset.itertuples()]
        return f"Recommended remediation for {target}:\n" + "\n".join(lines)

    if "summary" in lowered or "overview" in lowered:
        counts = assets["risk_level"].astype(str).str.lower().value_counts()
        return (
            f"Asset summary: total={len(assets)}, "
            f"high={counts.get('high', 0)}, medium={counts.get('medium', 0)}, low={counts.get('low', 0)}."
        )

    if selected_asset:
        detail = repo.fetch_asset_detail(selected_asset)
        risk_rows = detail.get("risk", [])
        findings_rows = detail.get("findings", [])
        if not risk_rows:
            return f"No details found for {selected_asset}."
        score = risk_rows[0].get("overall_risk_score", "N/A")
        level = risk_rows[0].get("risk_level", "N/A")
        return (
            f"{selected_asset} has risk score {score} ({level}) "
            f"with {len(findings_rows)} findings. Ask me for remediation steps to get patch guidance."
        )

    return "Ask me about high risk assets, remediation steps, or request a risk summary."


app.layout = html.Div(
    [
        html.H2("Unified Security Risk Dashboard"),
        html.Div(
            [
                html.Div([html.Div("Total Assets"), html.H3(id="total-assets", children="0")], style={"flex": "1", "padding": "10px", "border": "1px solid #ddd", "borderRadius": "8px"}),
                html.Div([html.Div("High Risk"), html.H3(id="high-assets", children="0")], style={"flex": "1", "padding": "10px", "border": "1px solid #ddd", "borderRadius": "8px"}),
                html.Div([html.Div("Medium Risk"), html.H3(id="medium-assets", children="0")], style={"flex": "1", "padding": "10px", "border": "1px solid #ddd", "borderRadius": "8px"}),
                html.Div([html.Div("Low Risk"), html.H3(id="low-assets", children="0")], style={"flex": "1", "padding": "10px", "border": "1px solid #ddd", "borderRadius": "8px"}),
            ],
            style={"display": "flex", "gap": "12px", "marginBottom": "14px"},
        ),
        html.Div(
            [
                dcc.Dropdown(
                    id="risk-filter",
                    options=[{"label": i, "value": i} for i in ["High", "Medium", "Low"]],
                    placeholder="Filter by risk level",
                    clearable=True,
                    style={"width": "250px"},
                ),
                dcc.Input(
                    id="asset-search",
                    type="text",
                    placeholder="Search by asset ID, host, owner",
                    style={"width": "300px"},
                ),
                dcc.Dropdown(id="asset-selector", placeholder="Select asset for detailed view", style={"width": "350px"}),
            ],
            style={"display": "flex", "gap": "12px", "marginBottom": "14px"},
        ),
        html.Div(
            [
                dcc.Graph(id="risk-distribution", style={"flex": "1"}),
                dcc.Graph(id="top-risk-assets", style={"flex": "1"}),
            ],
            style={"display": "flex", "gap": "12px"},
        ),
        html.H4(id="asset-count", style={"marginTop": "8px"}),
        dash_table.DataTable(
            id="asset-table",
            columns=[
                {"name": "Asset ID", "id": "asset_id"},
                {"name": "Hostname", "id": "hostname"},
                {"name": "IP", "id": "ip"},
                {"name": "OS", "id": "os"},
                {"name": "Business Unit", "id": "business_unit"},
                {"name": "Owner", "id": "owner"},
                {"name": "Criticality", "id": "criticality"},
                {"name": "Risk Score", "id": "overall_risk_score"},
                {"name": "Risk Level", "id": "risk_level"},
            ],
            data=[],
            page_size=10,
            sort_action="native",
            style_table={"overflowX": "auto"},
            style_cell={"textAlign": "left", "fontSize": 12, "padding": "6px"},
            style_header={"fontWeight": "bold"},
            style_data_conditional=[
                {"if": {"filter_query": "{risk_level} = High"}, "backgroundColor": "#fff0f0"},
                {"if": {"filter_query": "{risk_level} = Medium"}, "backgroundColor": "#fff9ee"},
                {"if": {"filter_query": "{risk_level} = Low"}, "backgroundColor": "#f3fff3"},
            ],
        ),
        html.H3("Selected Asset Details", style={"marginTop": "18px"}),
        html.Div(id="asset-detail-summary", style={"marginBottom": "10px"}),
        dash_table.DataTable(
            id="findings-table",
            columns=[
                {"name": "Source Tool", "id": "source_tool"},
                {"name": "Severity", "id": "severity"},
                {"name": "CVSS", "id": "cvss"},
                {"name": "CVE", "id": "cve"},
                {"name": "Title", "id": "title"},
                {"name": "Status", "id": "status"},
                {"name": "Remediation", "id": "remediation"},
            ],
            data=[],
            page_size=8,
            sort_action="native",
            style_table={"overflowX": "auto"},
            style_cell={"textAlign": "left", "fontSize": 12, "padding": "6px"},
            style_header={"fontWeight": "bold"},
        ),
        html.H4("AI Insight"),
        html.Pre(
            id="ai-insight",
            style={"whiteSpace": "pre-wrap", "border": "1px solid #ddd", "padding": "8px", "borderRadius": "6px"},
        ),
        html.H3("AI Security Assistant", style={"marginTop": "20px"}),
        dcc.Store(id="chat-history", data=[]),
        html.Div(id="chat-output", style={"border": "1px solid #ddd", "padding": "10px", "minHeight": "120px", "borderRadius": "6px"}),
        html.Div(
            [
                dcc.Input(id="chat-input", type="text", placeholder="Ask about security risks...", style={"flex": "1"}),
                html.Button("Send", id="chat-send", n_clicks=0),
            ],
            style={"display": "flex", "gap": "8px", "marginTop": "8px"},
        ),
    ],
    style={"maxWidth": "1000px", "margin": "0 auto", "fontFamily": "Arial"},
)


@app.callback(
    Output("risk-distribution", "figure"),
    Output("top-risk-assets", "figure"),
    Output("asset-count", "children"),
    Output("total-assets", "children"),
    Output("high-assets", "children"),
    Output("medium-assets", "children"),
    Output("low-assets", "children"),
    Output("asset-table", "data"),
    Output("asset-selector", "options"),
    Output("asset-selector", "value"),
    Input("risk-filter", "value"),
    Input("asset-search", "value"),
)
def update_dashboard(risk_filter: str | None, search_value: str | None):
    assets = load_assets()
    all_assets = assets.copy()

    if search_value:
        q = str(search_value).strip().lower()
        if q:
            mask = (
                assets["asset_id"].astype(str).str.lower().str.contains(q)
                | assets["hostname"].astype(str).str.lower().str.contains(q)
                | assets["owner"].astype(str).str.lower().str.contains(q)
            )
            assets = assets[mask]

    if risk_filter:
        assets = assets[assets["risk_level"] == risk_filter]

    risk_counts = all_assets["risk_level"].astype(str).str.lower().value_counts()
    total_count = len(all_assets)
    high_count = _safe_int(risk_counts.get("high", 0))
    medium_count = _safe_int(risk_counts.get("medium", 0))
    low_count = _safe_int(risk_counts.get("low", 0))

    if assets.empty:
        fig = px.bar(title="No asset data available")
        top_fig = px.bar(title="No top-risk assets")
        return (
            fig,
            top_fig,
            "Assets: 0",
            str(total_count),
            str(high_count),
            str(medium_count),
            str(low_count),
            [],
            [],
            None,
        )

    summary = assets.groupby("risk_level", as_index=False)["asset_id"].count().rename(columns={"asset_id": "asset_count"})
    fig = px.bar(summary, x="risk_level", y="asset_count", title="Asset Risk Distribution")
    fig.update_layout(yaxis_title="Asset Count", xaxis_title="Risk Level")

    top_assets = assets.sort_values("overall_risk_score", ascending=False).head(10)
    top_fig = px.bar(top_assets, x="asset_id", y="overall_risk_score", color="risk_level", title="Top Risk Assets")
    top_fig.update_layout(yaxis_title="Risk Score", xaxis_title="Asset")

    options = [
        {"label": f"{row.asset_id} - {row.hostname}", "value": row.asset_id}
        for row in assets.sort_values("overall_risk_score", ascending=False).itertuples()
    ]
    selected = options[0]["value"] if options else None
    table_data = assets.sort_values("overall_risk_score", ascending=False).to_dict("records")
    return (
        fig,
        top_fig,
        f"Assets: {len(assets)}",
        str(total_count),
        str(high_count),
        str(medium_count),
        str(low_count),
        table_data,
        options,
        selected,
    )


@app.callback(
    Output("asset-detail-summary", "children"),
    Output("findings-table", "data"),
    Output("ai-insight", "children"),
    Input("asset-selector", "value"),
)
def update_asset_detail(asset_id: str | None):
    if not asset_id:
        return "Select an asset to view complete details.", [], "No AI insight yet."
    details = repo.fetch_asset_detail(asset_id)

    risk_rows = details.get("risk", [])
    findings_rows = details.get("findings", [])
    ai_rows = details.get("ai_insight", [])

    if not risk_rows:
        return f"No detail data found for {asset_id}.", findings_rows, "No AI insight yet."

    risk = risk_rows[0]
    summary = html.Div(
        [
            html.Div(f"Asset: {asset_id}"),
            html.Div(f"Risk Score: {risk.get('overall_risk_score', 'N/A')}"),
            html.Div(f"Risk Level: {risk.get('risk_level', 'N/A')}"),
            html.Div(f"Findings: {len(findings_rows)}"),
        ]
    )

    ai_text = "No AI insight yet."
    if ai_rows:
        payload = ai_rows[0].get("payload_json", "")
        if isinstance(payload, (dict, list)):
            ai_text = json.dumps(payload, indent=2)
        else:
            payload_str = str(payload)
            try:
                ai_text = json.dumps(json.loads(payload_str), indent=2)
            except Exception:
                ai_text = payload_str
    return summary, findings_rows, ai_text


@app.callback(
    Output("chat-history", "data"),
    Output("chat-output", "children"),
    Output("chat-input", "value"),
    Input("chat-send", "n_clicks"),
    State("chat-input", "value"),
    State("asset-selector", "value"),
    State("chat-history", "data"),
    prevent_initial_call=True,
)
def chat_with_assistant(
    _n_clicks: int,
    user_message: str | None,
    selected_asset: str | None,
    history: list[dict] | None,
):
    chat_history = list(history or [])
    if not user_message or not str(user_message).strip():
        return chat_history, _as_chat_ui(chat_history), ""

    question = str(user_message).strip()
    answer = _build_chat_response(question, selected_asset)
    chat_history.append({"role": "user", "text": question})
    chat_history.append({"role": "assistant", "text": answer})
    return chat_history, _as_chat_ui(chat_history), ""


if __name__ == "__main__":
    app.run(debug=True, port=8050)
