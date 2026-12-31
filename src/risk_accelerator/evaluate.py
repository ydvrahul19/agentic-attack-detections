"""Measure the detector against labelled data, with parts switched off and with an attacker who adapts."""
import copy
from collections import Counter
from datetime import timedelta

from .detect import behaviours, run_sigma
from .incidents import ORDER, build_sessions, link_campaigns
from .ingest import principal, when

HOSTILE = {"attacker", "attacker_resource"}


def measure(events, labels, signals, cfg, at="high"):
    sessions = build_sessions(events, signals, cfg)
    tp = fp = fn = covered = 0
    flagged, bad, false_alarms, first = set(), set(), [], None
    for s in sessions:
        hostile = sum(labels[e["eventID"]] in HOSTILE for e in s.events)
        is_bad, alert = hostile > len(s.events) / 2, ORDER.index(s.severity) >= ORDER.index(at)
        if is_bad:
            bad.add(s.principal)
        if alert and is_bad:
            tp += 1
            covered += hostile
            flagged.add(s.principal)
            if at == "high" and s.crossed_high_at:
                first = min(filter(None, [first, s.crossed_high_at]))
        elif alert:
            fp += 1
            false_alarms.append(f"{s.principal.rsplit('/', 1)[-1]} ({Counter(labels[e['eventID']] for e in s.events).most_common(1)[0][0]})")
        elif is_bad:
            fn += 1
    total = sum(v in HOSTILE for v in labels.values())
    evil = [e for e in events if labels[e["eventID"]] in HOSTILE]
    start, first_key = when(evil[0]), when(next(e for e in evil if (e.get("userIdentity") or {}).get("arn")))
    top = [c for c in link_campaigns(sessions, cfg) if c.severity in ("high", "critical")]
    linked = [s for c in top for s in c.sessions]
    return {"at": at, "tp": tp, "fp": fp, "fn": fn, "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None, "event_coverage": covered / total,
            "identities_flagged": len(flagged), "identities_hostile": len(bad), "false_alarms": false_alarms,
            "serious_campaigns": len(top), "campaign_identities": len({s.principal for s in linked if s.principal in bad}),
            "campaign_event_coverage": sum(labels[e["eventID"]] in HOSTILE for s in linked for e in s.events) / total,
            "campaign_benign_sessions": sum(all(labels[e["eventID"]] not in HOSTILE for e in s.events) for s in linked),
            "minutes_from_first_stolen_key": round((first - first_key).total_seconds() / 60, 1) if first else None,
            "hours_to_first_high": round((first - start).total_seconds() / 3600, 1) if first else None}


# ---------- an attacker who has read this repository ----------

def _hostile(events, labels):
    return [e for e in events if labels[e["eventID"]] in HOSTILE]


def spoof_browser(events, labels):
    for e in _hostile(events, labels):
        e["userAgent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"


def drop_labels(events, labels):
    for e in _hostile(events, labels):
        (e.get("requestParameters") or {}).pop("comment", None)


def rotate_ips(events, labels):
    for n, e in enumerate(_hostile(events, labels)):
        if e["sourceIPAddress"].startswith(("203.", "198.")):
            e["sourceIPAddress"] = f"100.{64 + n // 65536}.{n // 256 % 256}.{n % 256}"


def slow_down(events, labels, factor=20):
    evs = _hostile(events, labels)
    t0 = when(evs[0])
    for e in evs:
        e["eventTime"] = (t0 + (when(e) - t0) * factor).strftime("%Y-%m-%dT%H:%M:%SZ")
    events.sort(key=lambda e: e["eventTime"])


def one_action_per_identity(events, labels):
    """The worst case for session scoring: every call spread so each session holds very little."""
    evs = _hostile(events, labels)
    seen = Counter()
    for e in evs:
        n = seen[principal(e)]
        seen[principal(e)] += 1
        e["eventTime"] = (when(e) + timedelta(hours=13 * n)).strftime("%Y-%m-%dT%H:%M:%SZ")
    events.sort(key=lambda e: e["eventTime"])


EVASIONS = {"spoofs a browser user agent": [spoof_browser], "drops its telltale SSM comments": [drop_labels],
            "new IP for every call": [rotate_ips], "20x slower": [slow_down],
            "all four together": [spoof_browser, drop_labels, rotate_ips, slow_down],
            "one call per 13 hours per identity": [one_action_per_identity]}


def full(events, labels, base, corr, cfg):
    sigma, behav = run_sigma(events, base, corr), behaviours(events, cfg)
    out = {"signals": len(sigma) + len(behav),
           "headline": [measure(events, labels, sigma + behav, cfg, a) for a in ("high", "medium")],
           "ablation": {"Sigma rules only": measure(events, labels, sigma, cfg),
                        "Behaviour checks only": measure(events, labels, behav, cfg)}, "evasion": {}}
    for name, steps in EVASIONS.items():
        changed = copy.deepcopy(events)
        for step in steps:
            step(changed, labels)
        out["evasion"][name] = measure(changed, labels, run_sigma(changed, base, corr) + behaviours(changed, cfg), cfg)
    return out


