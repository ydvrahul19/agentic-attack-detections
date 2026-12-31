import importlib.util
import json
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from risk_accelerator import cli, ingest, risk

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def result():
    return cli.pipeline(ROOT, ingest.load_events(ROOT / "data/cloudtrail_labelled.jsonl.gz")[0])


def by_asset(result, name):
    return [b for b in result["backlog"] if b["asset"]["name"] == name]


def test_every_source_reaches_the_backlog(result):
    assert {s for b in result["backlog"] for s in b["finding"]["sources"]} == {
        "qualys", "tenable", "wiz", "prisma", "burp", "inspector", "config"}


def test_guardduty_compromise_makes_an_internal_flaw_p1(result):
    (row,) = by_asset(result, "intranet-wiki-01")
    assert row["priority"] == "P1" and row["threat"]["evidence"] == ["GuardDuty"]


def test_low_guardduty_and_archived_findings_change_nothing(result):
    assert [(b["priority"], b["threat"]["state"]) for b in by_asset(result, "isolated-dev-01")] == [("P4", "none")]


def test_macie_raises_a_bucket_without_exposure(result):
    (row,) = by_asset(result, "customer-exports")
    assert row["asset"]["sensitive_data"] and row["priority"] == "P2"


def test_azure_exposure_comes_from_resource_graph(result):
    (row,) = by_asset(result, "azure-claims-01")
    assert row["asset"]["internet_exposed"] and row["priority"] == "P1"


def test_independent_evidence_is_combined(result):
    assert by_asset(result, "payments-api-01")[0]["threat"]["evidence"] == ["GuardDuty", "CAMP-01"]


def test_real_score_replaces_estimate(result):
    (row,) = [b for b in by_asset(result, "payments-api-01") if b["finding"]["cve"] is None]
    assert (row["finding"]["cvss"], row["finding"]["estimated"], row["finding"]["sources"]) == (7.0, False, ["wiz", "prisma"])


def test_artex_probes_hit_only_the_probed_host(result):
    assert {h for h, _ in result["artex"]} == {"shop-test.example.com"}
    assert sum(result["artex"].values()) == 3


def test_burp_xml_entities_are_refused(tmp_path):
    from defusedxml import DefusedXmlException
    shutil.copy(ROOT / "data/synthetic/web_hosts.json", tmp_path)
    (tmp_path / "burp.xml").write_text('<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><issues>&x;</issues>')
    with pytest.raises(DefusedXmlException):
        risk._burp(tmp_path)


def test_attack_techniques_are_all_named(result):
    assert result["attack"] and all(t["name"] != t["id"] for t in result["attack"])


def test_agentcore_tools(result, tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("agentcore_tool", ROOT / "agent-governance/agentcore_tool.py")
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    (tmp_path / "backlog.json").write_text(json.dumps(result["backlog"]))
    (tmp_path / "triage.json").write_text(json.dumps(result["triage"]))
    monkeypatch.setattr(tool, "DATA", tmp_path)

    def call(name, event):
        custom = {"bedrockAgentCoreToolName": f"risk___{name}"}
        return tool.lambda_handler(event, SimpleNamespace(client_context=SimpleNamespace(custom=custom)))

    top = call("get_backlog", {"priority": "P1", "limit": 3})["findings"]
    assert len(top) == 3 and {f["priority"] for f in top} == {"P1"}
    assert call("get_campaigns", {})["campaigns"][0]["severity"] == "critical"
    assert "error" in call("isolate_instance", {}) and "error" in call("get_backlog", {"limit": 9999})
    assert {t["name"] for t in json.loads((ROOT / "agent-governance/tools.json").read_text())} == set(tool.TOOLS)


@pytest.mark.skipif(not shutil.which("dogwood"), reason="needs the Dogwood CLI")
def test_dogwood_replay():
    folder = ROOT / "agent-governance"
    out = subprocess.run(["dogwood", "replay", "containment.dw", "--policy-schema", "schema.cedarschema", "--event-schema",
                          "events.dwschema", "--trace", "trace.log"], cwd=folder, capture_output=True, text=True, check=True).stdout
    assert out == (folder / "expected-verdicts.txt").read_text()


@pytest.mark.skipif(not shutil.which("pwsh"), reason="needs PowerShell 7")
def test_powershell_export(tmp_path):
    script = str(ROOT / "scripts/Invoke-RiskAccelerator.ps1")
    subprocess.run(["pwsh", "-NoProfile", "-File", script, "-OutDir", str(tmp_path)], check=True, capture_output=True, cwd=ROOT)
    rows = risk._csv(tmp_path / "tickets.csv")
    assert len(rows) == 8 and {r["Priority"] for r in rows} == {"P1"}
