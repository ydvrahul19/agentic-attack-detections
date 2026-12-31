"""risk-accel run | evaluate"""
import argparse
import json
import sys
from collections import Counter
from pathlib import Path

import yaml

from . import risk
from .detect import behaviours, load_rules, run_sigma, web_hits
from .evaluate import full
from .incidents import build_sessions, link_campaigns
from .ingest import load_events
from .report import render
from .triage import triage

ROOT = Path(__file__).resolve().parents[2]


def pipeline(root, events, provider="offline", data=None, approvals=()):
    root, data = Path(root), Path(data or Path(root) / "data/synthetic")
    cfg = yaml.safe_load((root / "config/scoring.yaml").read_text(encoding="utf-8"))
    base, corr = load_rules(root / "rules/upstream", root / "rules/own", root / "rules/artex")
    signals = run_sigma(events, base, corr) + behaviours(events, cfg)
    campaigns = link_campaigns(build_sessions(events, signals, cfg), cfg)
    threats, sensitive = risk.hub_context(data)
    for rid, t in risk.threat_states(campaigns).items():
        for source in t["evidence"]:
            risk.merge_threat(threats, rid, t["state"], source)
    web_log = [json.loads(x) for x in (data / "web_access.jsonl").read_text(encoding="utf-8").splitlines()]
    hosts, artex = json.loads((data / "web_hosts.json").read_text(encoding="utf-8")), web_hits(web_log, base)
    for host, _, _ in artex:
        risk.merge_threat(threats, hosts.get(host, host), "targeted", "ARTEX web probe")
    assets, drift = risk.resolve_assets(risk._csv(data / "cmdb.csv"),
                                        json.loads((data / "cloud_inventory.json").read_text(encoding="utf-8"))["instances"]
                                        + risk.azure_inventory(data), sensitive)
    backlog = risk.prioritise(risk.load_findings(data), assets, threats, root / "policy/priority.rego")
    serious = [c for c in campaigns if c.severity in ("high", "critical")]
    names = json.loads((root / "config/attack_names.json").read_text(encoding="utf-8"))
    seen = Counter(t for c in serious for s in c.sessions for b in s.breakdown for t in b["techniques"])
    seen.update(t for _, _, ts in artex for t in ts)
    attack = [{"id": t, "name": names.get(t, t), "signals": n} for t, n in seen.most_common()]
    return {"attack": attack, "artex": Counter((h, r) for h, r, _ in artex), "events": len(events), "signals": len(signals), "campaigns": campaigns, "drift": drift, "backlog": backlog,
            "triage": [triage(c, assets, root / "policy/agent_actions.cedar", provider, approvals) for c in serious],
            "pqc": risk.pqc_review(risk._csv(data / "crypto_inventory.csv"))}


def main(argv=None):
    p = argparse.ArgumentParser(prog="risk-accel", description=__doc__)
    p.add_argument("command", choices=["run", "evaluate"])
    p.add_argument("--root", default=ROOT, type=Path, help="folder holding rules/, policy/, config/ and data/")
    p.add_argument("--events", type=Path, help="CloudTrail file (default: the labelled sample)")
    p.add_argument("--provider", choices=["offline", "bedrock"], default="offline")
    p.add_argument("--out", type=Path, default=Path("out"))
    a = p.parse_args(argv)
    events, labels = load_events(a.events or a.root / "data/cloudtrail_labelled.jsonl.gz")
    a.out.mkdir(parents=True, exist_ok=True)

    if a.command == "evaluate":
        cfg = yaml.safe_load((a.root / "config/scoring.yaml").read_text(encoding="utf-8"))
        res = full(events, labels, *load_rules(a.root / "rules/upstream", a.root / "rules/own", a.root / "rules/artex"), cfg)
        (a.out / "evaluation.json").write_text(json.dumps(res, indent=2))
        rows = [(f"baseline, alert at {m['at']}", m) for m in res["headline"]] + list(res["ablation"].items())
        rows += [(f"attacker: {k}", v) for k, v in res["evasion"].items()]
        print(f"{'case':<46}{'precision':>10}{'recall':>8}{'events':>8}{'identities':>12}  false alarms   (unit: session)")
        for name, m in rows:
            pr = "-" if m["precision"] is None else f"{m['precision']:.0%}"
            print(f"{name:<46}{pr:>10}{m['recall']:>8.0%}{m['event_coverage']:>8.0%}"
                  f"{m['identities_flagged']:>7}/{m['identities_hostile']:<4}  {', '.join(m['false_alarms']) or 'none'}")
        base = res["headline"][0]
        print(f"\n{base['serious_campaigns']} serious campaign(s) covering {base['campaign_identities']}/{base['identities_hostile']} hostile "
              f"identities and {base['campaign_event_coverage']:.0%} of hostile events, with {base['campaign_benign_sessions']} benign sessions pulled in")
        print(f"first high alert: {base['hours_to_first_high']} h after the first anonymous probe, "
              f"{base['minutes_from_first_stolen_key']} min after the first use of a stolen credential")
        # Regression gate for CI, set below today's result.
        return 0 if (base["precision"] or 0) >= 0.95 and base["event_coverage"] >= 0.85 else 1

    result = pipeline(a.root, events, a.provider)
    (a.out / "report.html").write_text(render(result), encoding="utf-8")
    (a.out / "backlog.json").write_text(json.dumps(result["backlog"], indent=2))
    (a.out / "triage.json").write_text(json.dumps(result["triage"], indent=2))
    print(f"{result['events']} events -> {result['signals']} signals -> {len(result['campaigns'])} campaigns "
          f"({len(result['triage'])} high or critical)")
    for r in result["backlog"]:
        print(f"{r['priority']}  {r['asset']['name']:<18} CVSS {r['finding']['cvss']:<5} {r['finding']['title'][:44]:<45} {r['reasons'][0]}")
    print(f"\n{a.out / 'report.html'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
