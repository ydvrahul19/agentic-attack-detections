"""Detection: Sigma rules, Sigma correlations and behaviour checks. Each result is a Signal with evidence."""
import ipaddress
import json
import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

import yaml
from sigma import conditions as C
from sigma import types as T
from sigma.rule import SigmaRule

from .ingest import flatten, instance_of, is_external, principal, when


@dataclass
class Signal:
    name: str
    level: str
    principal: str
    fired_at: object
    events: list
    techniques: list = field(default_factory=list)
    kind: str = "rule"
    detail: str = ""


# ---------- Sigma ----------

def _regex(value):
    parts = {T.SpecialChars.WILDCARD_MULTI: ".*", T.SpecialChars.WILDCARD_SINGLE: "."}
    pattern = "".join(re.escape(p) if isinstance(p, str) else parts[p] for p in value.s)
    flags = re.DOTALL if isinstance(value, T.SigmaCasedString) else re.DOTALL | re.IGNORECASE
    return re.compile(pattern, flags)


def _value_matches(value, actual):
    if isinstance(value, T.SigmaExpansion):
        return any(_value_matches(v, actual) for v in value.values)
    if isinstance(value, T.SigmaNull):
        return actual is None
    if actual is None:
        return False
    if isinstance(value, T.SigmaString):
        return _regex(value).fullmatch(str(actual)) is not None
    if isinstance(value, T.SigmaBool):
        return str(actual).lower() == str(value.boolean).lower()
    if isinstance(value, T.SigmaNumber):
        try:
            return float(actual) == float(value.number)
        except (TypeError, ValueError):
            return False
    if isinstance(value, T.SigmaRegularExpression):
        return re.search(str(value.regexp), str(actual)) is not None
    if isinstance(value, T.SigmaCIDRExpression):
        try:
            return ipaddress.ip_address(str(actual)) in ipaddress.ip_network(str(value.cidr), strict=False)
        except ValueError:
            return False
    raise NotImplementedError(type(value).__name__)  # fail loudly: a skipped rule is a silent blind spot


def _matches(node, ev):
    if isinstance(node, C.ConditionAND):
        return all(_matches(a, ev) for a in node.args)
    if isinstance(node, C.ConditionOR):
        return any(_matches(a, ev) for a in node.args)
    if isinstance(node, C.ConditionNOT):
        return not _matches(node.args[0], ev)
    if isinstance(node, C.ConditionFieldEqualsValueExpression):
        actual = ev.get(node.field)
        return any(_value_matches(node.value, a) for a in (actual if isinstance(actual, list) else [actual]))
    raise NotImplementedError(type(node).__name__)


def _techniques(doc):
    return [t[7:].upper() for t in doc.get("tags", []) if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)]


def load_rules(*folders):
    base, corr = [], []
    for folder in folders:
        for path in sorted(Path(folder).glob("*.yml")):
            for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
                if not doc:
                    continue
                if "correlation" in doc:
                    corr.append(doc)
                else:
                    base.append((doc, SigmaRule.from_dict(doc)))
    return base, corr


def _span(text):
    return timedelta(seconds=int(text[:-1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[text[-1]])


def run_sigma(events, base, corr):
    flat = [(e, flatten(e)) for e in events]
    hits, signals = {}, []
    for doc, rule in base:
        if doc["logsource"].get("service") != "cloudtrail":
            continue
        parsed = [c.parsed for c in rule.detection.parsed_condition]
        matched = [(e, f) for e, f in flat if any(_matches(p, f) for p in parsed)]
        hits[str(doc["id"])] = matched
        per = defaultdict(list)
        for e, _ in matched:
            per[principal(e)].append(e)
        for who, evs in per.items():
            for e in evs:
                signals.append(Signal(doc["title"], doc["level"], who, when(e), [e], _techniques(doc)))
    for doc in corr:
        c = doc["correlation"]
        groups = defaultdict(list)
        for rid in c["rules"]:
            for e, f in hits.get(str(rid), []):
                groups[tuple(str(f.get(g)) for g in c.get("group-by", []))].append((e, f))
        if c["type"] not in ("event_count", "value_count"):
            continue  # `temporal` correlations are not implemented (one upstream rule; see README limits)
        need, fieldname = c["condition"].get("gte"), c["condition"].get("field")
        if need is None:
            raise NotImplementedError(f"{doc['title']}: only gte conditions are supported")
        for rows in groups.values():
            rows.sort(key=lambda r: r[0]["eventTime"])
            win, quiet_until = deque(), None
            for e, f in rows:
                win.append((e, f))
                while when(e) - when(win[0][0]) > _span(c["timespan"]):
                    win.popleft()
                n = len(win) if c["type"] == "event_count" else len({json.dumps(x.get(fieldname)) for _, x in win})
                if n >= need and (quiet_until is None or when(e) >= quiet_until):
                    signals.append(Signal(doc["title"], doc["level"], principal(e), when(e),
                                          [x for x, _ in win], _techniques(doc), "correlation", f"{n} in {c['timespan']}"))
                    quiet_until = when(e) + _span(c["timespan"])
    return signals


def web_hits(rows, base):
    """ARTEX and similar rules over web server logs. Returns (host, rule title, techniques) for each matching request."""
    web = [(d, [c.parsed for c in r.detection.parsed_condition]) for d, r in base if d["logsource"].get("category") == "webserver"]
    return [(row["host"], d["title"], _techniques(d)) for row in rows for d, parsed in web if any(_matches(p, row) for p in parsed)]


# ---------- behaviour checks: what an automated intruder does, whatever tool it uses ----------

BROWSER = re.compile(r"^\[?Mozilla/5\.0 \((Windows NT|Macintosh|X11)")


def behaviours(events, cfg):
    owned, b = cfg["owned_networks"], cfg["behaviours"]
    out, by_who, by_ip = [], defaultdict(list), defaultdict(list)
    for e in events:
        by_who[principal(e)].append(e)
        machine_identity = (e.get("userIdentity") or {}).get("type") == "IAMUser" or instance_of(e)
        # People behind one office address share an IP, so only non-human credentials count towards fan-out.
        if machine_identity and is_external(e.get("sourceIPAddress"), owned):
            by_ip[e["sourceIPAddress"]].append(e)
        if instance_of(e) and is_external(e.get("sourceIPAddress"), owned):
            out.append(Signal("Instance role credentials used from outside the estate", "high", principal(e), when(e),
                              [e], ["T1552.005", "T1078.004"], "behaviour", e["sourceIPAddress"]))

    for who, evs in by_who.items():
        win, quiet = deque(), None
        for e in evs:
            if not is_external(e.get("sourceIPAddress"), owned) or BROWSER.match(e.get("userAgent", "")):
                continue
            win.append(e)
            while when(e) - when(win[0]) > timedelta(seconds=60):
                win.popleft()
            if len(win) >= b["tempo_calls_per_minute"] and (quiet is None or when(e) >= quiet):
                out.append(Signal("Machine-speed API activity", "medium", who, when(e), list(win),
                                  ["T1580"], "behaviour", f"{len(win)} calls in 60s"))
                quiet = when(e) + timedelta(hours=1)

    for ip, evs in by_ip.items():
        win, seen = deque(), set()
        for e in evs:
            win.append(e)
            while when(e) - when(win[0]) > timedelta(hours=24):
                win.popleft()
            ids = {principal(x) for x in win}
            if len(ids) >= b["fanout_identities"]:
                for who in ids - seen:
                    seen.add(who)
                    out.append(Signal("One outside address driving many machine identities", "high", who, when(e),
                                      [x for x in win if principal(x) == who][-5:], ["T1078.004"], "behaviour",
                                      f"{ip}: {len(ids)} identities in 24h"))
    return out
