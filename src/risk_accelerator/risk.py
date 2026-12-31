"""Normalise scanner exports, resolve assets by resource ID, attach attack evidence, and let Rego decide priority."""
import csv
import json
import os
import shutil
import subprocess
from pathlib import Path

from defusedxml.ElementTree import parse as parse_xml

# For tools that give a label and no score. Marked as estimated everywhere it is used.
ESTIMATED = {"critical": 9.0, "high": 7.5, "medium": 5.0, "low": 2.5, "informational": 0.0, "information": 0.0}


def _num(v):
    return float(v) if v not in (None, "") else None


def _csv(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def load_findings(folder):
    folder, rows = Path(folder), []
    for r in _csv(folder / "qualys.csv"):
        rows.append(dict(source="qualys", resource_id=r["EC2 Instance ID"], title=r["Title"], cve=r["CVE ID"] or None,
                         cvss=_num(r["CVSS3 Base"]), vpr=None))
    for r in _csv(folder / "tenable.csv"):
        rows.append(dict(source="tenable", resource_id=r["asset.aws_ec2_instance_id"], title=r["plugin.name"],
                         cve=r["plugin.cve"] or None, cvss=_num(r["plugin.cvss3_base_score"]), vpr=_num(r["plugin.vpr_score"])))
    for r in json.loads((folder / "wiz.json").read_text(encoding="utf-8"))["issues"]:
        rows.append(dict(source="wiz", resource_id=r["resourceId"], title=r["control"], cve=r["cve"], cvss=r["cvss"], vpr=None))
    rows += _prisma(folder) + _burp(folder) + _security_hub_findings(folder)
    for r in rows:
        r["resource_id"] = short_id(r["resource_id"])
    kev, merged = set(json.loads((folder / "known_exploited.json").read_text(encoding="utf-8"))), {}
    for r in rows:
        key = (r["resource_id"], r["cve"] or r["title"])
        m = merged.setdefault(key, {**r, "sources": [], "known_exploited": r["cve"] in kev, "estimated": r.get("estimated", False)})
        if r["source"] not in m["sources"]:
            m["sources"].append(r["source"])
        # A real score always replaces an estimated one.
        if m["estimated"] and not r.get("estimated"):
            m["cvss"], m["estimated"] = r["cvss"], False
        elif m["estimated"] == r.get("estimated", False):
            m["cvss"] = max(m["cvss"], r["cvss"])
        m["vpr"] = max((v for v in (m["vpr"], r["vpr"]) if v is not None), default=None)
    for m in merged.values():
        m.pop("source")
    return list(merged.values())


def short_id(resource):
    """One form per resource: AWS ARNs to the ID AWS tools print, Azure IDs to lower case (Azure ignores case)."""
    if resource.startswith("arn:"):
        return resource.split(":", 5)[5].rsplit("/", 1)[-1]
    return resource.lower() if resource.startswith("/subscriptions/") else resource


def _labelled(source, resource, title, label):
    return dict(source=source, resource_id=resource, title=title, cve=None, cvss=ESTIMATED[label.lower()], vpr=None, estimated=True)


def _prisma(folder):
    return [_labelled("prisma", r["Resource ID"], r["Policy Name"], r["Severity"]) for r in _csv(folder / "prisma_cloud.csv")]


def _burp(folder):
    """Burp XML names a web host, so a small host-to-resource map is needed. An unmapped host stays visible as unknown."""
    hosts, out = json.loads((folder / "web_hosts.json").read_text(encoding="utf-8")), []
    for i in parse_xml(folder / "burp.xml").getroot().iter("issue"):
        host = i.findtext("host").split("://", 1)[-1].split(":")[0]
        out.append(_labelled("burp", hosts.get(host, host), f"{i.findtext('name')} at {i.findtext('path')}", i.findtext("severity")))
    return out


def _hub(folder):
    findings = json.loads((folder / "security_hub.json").read_text(encoding="utf-8"))["Findings"]
    return [f for f in findings if f.get("RecordState") == "ACTIVE"]


def _security_hub_findings(folder):
    """Inspector and Config say what is weak. GuardDuty and Macie are context, handled in hub_context."""
    out = []
    for f in _hub(folder):
        rid, source = f["Resources"][0]["Id"], f["ProductName"].lower()
        if source == "inspector":
            for v in f["Vulnerabilities"]:
                out.append(dict(source=source, resource_id=rid, title=f["Title"], cve=v["Id"],
                                cvss=max(c["BaseScore"] for c in v["Cvss"]), vpr=None))
        elif source == "config":
            out.append(_labelled(source, rid, f["Title"], f["Severity"]["Label"]))
    return out


COMPROMISE = ("InstanceCredentialExfiltration", "C&CActivity", "Backdoor:", "CryptoCurrency:")


def hub_context(folder):
    """GuardDuty becomes attack evidence; Macie marks where sensitive data lives."""
    threats, sensitive = {}, set()
    for f in _hub(Path(folder)):
        rid = short_id(f["Resources"][0]["Id"])
        if f["ProductName"] == "Macie":
            sensitive.add(rid)
        elif f["ProductName"] == "GuardDuty" and f["Severity"]["Label"] in ("HIGH", "CRITICAL"):
            hit = any(c in t for c in COMPROMISE for t in f.get("Types", []))
            merge_threat(threats, rid, "compromised" if hit else "targeted", "GuardDuty")
    return threats, sensitive


def merge_threat(threats, rid, state, evidence):
    """Keep the strongest state and every source that supports it."""
    t = threats.setdefault(rid, {"state": state, "evidence": []})
    if state == "compromised":
        t["state"] = state
    if evidence not in t["evidence"]:
        t["evidence"].append(evidence)


def azure_inventory(folder):
    """Rows as returned by queries/azure_vm_inventory.kql in Azure Resource Graph."""
    rows = json.loads((Path(folder) / "azure_resource_graph.json").read_text(encoding="utf-8"))["data"]
    return [{"resource_id": short_id(r["id"]), "private_ip": r["privateIp"], "internet_exposed": bool(r["publicIp"]),
             "state": r["powerState"]} for r in rows]


def live_inventory(ec2):
    """The same shape as cloud_inventory.json, from AWS. A public IP is a proxy for exposure, not proof of it."""
    out = []
    for page in ec2.get_paginator("describe_instances").paginate():
        for res in page["Reservations"]:
            for i in res["Instances"]:
                out.append({"resource_id": i["InstanceId"], "private_ip": i.get("PrivateIpAddress"),
                            "internet_exposed": bool(i.get("PublicIpAddress")), "state": i["State"]["Name"]})
    return out


def resolve_assets(cmdb_rows, cloud, sensitive=()):
    """Join on resource ID only: IPs are reused, so an IP match can pin a flaw on the wrong server.

    The cloud API wins on technical facts, the CMDB on business facts. Every disagreement is reported.
    """
    live, assets, drift = {c["resource_id"]: c for c in cloud}, {}, []
    for r in cmdb_rows:
        iid = short_id(r["resource_id"])
        c = live.get(iid)
        a = {"resource_id": iid, "name": r["name"], "environment": r["environment"], "criticality": r["criticality"],
             "matched": c is not None, "sensitive_data": iid in sensitive, "internet_exposed": c["internet_exposed"] if c else r["internet_exposed"] == "true"}
        assets[iid] = a
        if c is None:
            drift.append(f"{r['name']}: in the CMDB but not in the cloud account")
            continue
        if c["internet_exposed"] != (r["internet_exposed"] == "true"):
            drift.append(f"{r['name']}: CMDB says internet_exposed={r['internet_exposed']}, cloud says {str(c['internet_exposed']).lower()}")
        if (c["private_ip"] or "") != r["private_ip"]:
            drift.append(f"{r['name']}: IP changed from {r['private_ip']} to {c['private_ip']}")
    return assets, drift


def threat_states(campaigns):
    """instance id -> strongest evidence. Only high and critical campaigns may move a priority."""
    out = {}
    for c in campaigns:
        if c.severity not in ("high", "critical"):
            continue
        for iid in c.targeted_assets:
            merge_threat(out, iid, "targeted", c.id)
        for iid in c.compromised_assets:
            merge_threat(out, iid, "compromised", c.id)
    return out


def prioritise(findings, assets, threats, policy):
    opa = os.environ.get("OPA_BIN") or shutil.which("opa")
    if not opa:
        raise RuntimeError("OPA not found. Install it (see README) or set OPA_BIN; there is no fallback scoring.")
    unknown = {"name": "unknown", "environment": "unknown", "criticality": "medium", "matched": False, "internet_exposed": False, "sensitive_data": False}
    items = [{"finding": f, "asset": assets.get(f["resource_id"], unknown),
              "threat": threats.get(f["resource_id"], {"state": "none", "evidence": []})} for f in findings]
    run = subprocess.run([opa, "eval", "--format=json", "--stdin-input", "--data", str(policy), "data.risk.decisions"],  # noqa: S603 - fixed arguments, data on stdin
                         input=json.dumps({"items": items}), capture_output=True, text=True, check=True)
    decisions = json.loads(run.stdout)["result"][0]["expressions"][0]["value"]
    if len(decisions) != len(items):
        raise RuntimeError("policy returned a different number of decisions than findings")
    rows = [{**i, **d} for i, d in zip(items, decisions, strict=True)]
    return sorted(rows, key=lambda r: (r["priority"], r["threat"]["state"] != "compromised", -r["finding"]["cvss"]))


def pqc_review(rows):
    """Harvest-now-decrypt-later: what matters is how long captured data stays valuable, not how long the session lasts."""
    out = []
    for r in rows:
        years, hybrid = int(r["data_retention_years"]), "MLKEM" in r["key_exchange"].upper()
        if hybrid:
            verdict = ("ok", "Key exchange is hybrid post-quantum. Signatures are a separate, later migration.")
        elif years >= 5:
            verdict = ("migrate first", f"Traffic recorded today is still sensitive in {years} years; move to X25519MLKEM768.")
        else:
            verdict = ("later", "Data loses value quickly, so recorded traffic is worth little.")
        # Forging needs a quantum computer at the time of use, so signatures are not exposed by recording traffic today.
        old = r["signature"].upper().startswith(("RSA", "ECDSA", "ED25519"))
        sign = "plan for ML-DSA; not retroactive" if old else "post-quantum"
        out.append({**r, "status": verdict[0], "why": verdict[1], "signature_plan": sign})
    return sorted(out, key=lambda r: ["migrate first", "later", "ok"].index(r["status"]))
