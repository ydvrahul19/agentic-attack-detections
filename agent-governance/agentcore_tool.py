"""Read-only tools for Amazon Bedrock AgentCore Gateway (Lambda target). Tool definitions are in tools.json.

There is no containment tool here on purpose: an agent cannot misuse a tool it does not have.
"""
import json
import os
from pathlib import Path

DATA = Path(os.environ.get("RISK_OUT", "out"))
PRIORITIES = ("P1", "P2", "P3", "P4")


def get_backlog(event):
    wanted, limit = event.get("priority"), event.get("limit", 20)
    if wanted is not None and wanted not in PRIORITIES:
        return {"error": f"priority must be one of {', '.join(PRIORITIES)}"}
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 50:
        return {"error": "limit must be a whole number from 1 to 50"}
    rows = [r for r in json.loads((DATA / "backlog.json").read_text(encoding="utf-8")) if wanted in (None, r["priority"])]
    return {"total": len(rows), "findings": [
        {"priority": r["priority"], "asset": r["asset"]["name"], "title": r["finding"]["title"], "reasons": r["reasons"]}
        for r in rows[:limit]]}


def get_campaigns(event):
    rows = json.loads((DATA / "triage.json").read_text(encoding="utf-8"))
    return {"campaigns": [{k: r[k] for k in ("campaign", "severity", "score", "summary", "claims")} for r in rows]}


TOOLS = {"get_backlog": get_backlog, "get_campaigns": get_campaigns}


def lambda_handler(event, context):
    # The gateway sends "<target>___<tool>".
    name = context.client_context.custom["bedrockAgentCoreToolName"].split("___", 1)[-1]
    return TOOLS[name](event) if name in TOOLS else {"error": "unknown tool"}
