"""Turn signals into scored sessions, then link sessions into campaigns. Every point is traceable to a signal."""
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

from .ingest import instance_of, is_external, principal, when

ORDER = ["none", "low", "medium", "high", "critical"]


@dataclass
class Session:
    principal: str
    events: list
    signals: list = field(default_factory=list)
    score: int = 0
    severity: str = "none"
    breakdown: list = field(default_factory=list)
    crossed_high_at: object = None


@dataclass
class Campaign:
    id: str
    sessions: list
    score: int
    severity: str
    sources: list
    compromised_assets: list
    targeted_assets: list


def severity(score, cfg):
    out = "low" if score else "none"
    for name in ("medium", "high", "critical"):
        if score >= cfg["severity"][name]:
            out = name
    return out


def build_sessions(events, signals, cfg):
    """One principal's activity, split where it goes quiet for `session_gap_hours`."""
    gap, per = timedelta(hours=cfg["session_gap_hours"]), defaultdict(list)
    for e in events:
        per[principal(e)].append(e)
    sessions, owner = [], {}
    for who, evs in per.items():
        current = None
        for e in evs:
            if current is None or when(e) - when(current.events[-1]) > gap:
                current = Session(who, [])
                sessions.append(current)
            current.events.append(e)
            owner[e["eventID"]] = current
    for s in signals:
        owner[s.events[-1]["eventID"]].signals.append(s)
    for sess in sessions:
        _score(sess, cfg)
    _remember(sessions, cfg)
    return sessions


def _remember(sessions, cfg):
    """Catch slow attackers: add up an identity's distinct signals over a longer window than one session.

    A low signal joins the history but cannot raise the alert, or routine errors on a once-attacked server would.
    """
    m, history = cfg["identity_memory"], defaultdict(list)
    for sess in sorted(sessions, key=lambda s: when(s.events[0])):
        past = history[sess.principal]
        for s in sorted(sess.signals, key=lambda s: s.fired_at):
            past[:] = [p for p in past if s.fired_at - p.fired_at <= timedelta(days=m["days"])] + [s]
            levels = {p.name: p.level for p in past}
            total = sum(cfg["points"][v] for v in levels.values())
            strong = ORDER.index(s.level) >= ORDER.index("medium") if s.level in ORDER else False
            if strong and total >= m["points"] and ORDER.index(sess.severity) < ORDER.index("high"):
                sess.breakdown.append({"signal": "Signals adding up slowly across sessions", "kind": "memory", "level": "high",
                                       "points": 0, "count": 1, "detail": f"{len(levels)} kinds in {m['days']} days",
                                       "techniques": [], "event_id": s.events[-1]["eventID"]})
                sess.score = max(sess.score, cfg["severity"]["high"])
                sess.severity, sess.crossed_high_at = severity(sess.score, cfg), s.fired_at


def _score(sess, cfg):
    """Each distinct signal counts once, so a noisy rule firing 400 times cannot buy a high score alone."""
    total, seen = 0, {}
    for s in sorted(sess.signals, key=lambda s: s.fired_at):
        if s.name in seen:
            seen[s.name]["count"] += 1
            continue
        pts = cfg["points"][s.level]
        total += pts
        seen[s.name] = {"signal": s.name, "kind": s.kind, "level": s.level, "points": pts, "count": 1,
                        "detail": s.detail, "techniques": s.techniques, "event_id": s.events[-1]["eventID"]}
        if sess.crossed_high_at is None and total >= cfg["severity"]["high"]:
            sess.crossed_high_at = s.fired_at
    sess.score, sess.breakdown = min(total, 100), list(seen.values())
    sess.severity = severity(sess.score, cfg)


def link_campaigns(sessions, cfg):
    """Union sessions of medium or above that share an outside source address or the same identity."""
    hot = [s for s in sessions if ORDER.index(s.severity) >= 2]
    parent = list(range(len(hot)))

    def root(i):
        while parent[i] != i:
            i = parent[i]
        return i

    first = {}
    for i, s in enumerate(hot):
        parent[root(i)] = root(first.setdefault(s.principal, i))
        for ip in {e.get("sourceIPAddress") for e in s.events}:
            if is_external(ip, cfg["owned_networks"]):
                parent[root(i)] = root(first.setdefault(ip, i))
    groups = defaultdict(list)
    for i, s in enumerate(hot):
        groups[root(i)].append(s)
    ranked = sorted(groups.values(), key=lambda g: (-max(s.score for s in g), -len(g)))
    out = []
    for n, group in enumerate(ranked, 1):
        ips, owned_assets, targets = set(), set(), set()
        for s in group:
            for e in s.events:
                outside = is_external(e.get("sourceIPAddress"), cfg["owned_networks"])
                if outside:
                    ips.add(e["sourceIPAddress"])
                    if instance_of(e):
                        owned_assets.add(instance_of(e))
                params = e.get("requestParameters") or {}
                if e["eventName"] in cfg["asset_target_calls"] and not e.get("errorCode"):
                    for key in ("instanceId", "instanceIds"):
                        v = params.get(key) or []
                        targets.update(v if isinstance(v, list) else [v])
        score = max(s.score for s in group)
        out.append(Campaign(f"CAMP-{n:02d}", group, score, severity(score, cfg), sorted(ips),
                            sorted(owned_assets), sorted(t for t in targets - owned_assets if t.startswith("i-"))))
    return out
