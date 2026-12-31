"""Load CloudTrail events. Ground-truth labels are split off here so no detector can see them."""
import gzip
import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path


def load_events(path):
    """Return (events, labels). Accepts JSON lines or CloudTrail's {"Records": [...]}, optionally gzipped."""
    path = Path(path)
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8") as f:
        text = f.read()
    try:
        whole = json.loads(text)
        records = whole.get("Records", [whole]) if isinstance(whole, dict) else whole
    except json.JSONDecodeError:
        records = [json.loads(line) for line in text.splitlines() if line.strip()]
    labels = {}
    for r in records:
        label = r.pop("label", None)
        if label:
            labels[r["eventID"]] = label
    records.sort(key=lambda r: r["eventTime"])
    return records, labels


def when(event):
    return datetime.strptime(event["eventTime"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def flatten(obj, prefix="", out=None):
    """Nested JSON to the dotted field names Sigma rules use; lists become multi-valued fields."""
    out = {} if out is None else out
    if isinstance(obj, dict):
        for k, v in obj.items():
            flatten(v, f"{prefix}{k}.", out)
    elif isinstance(obj, list):
        for v in obj:
            flatten(v, prefix, out)
    else:
        key = prefix[:-1]
        if key in out:
            out[key] = (out[key] if isinstance(out[key], list) else [out[key]]) + [obj]
        else:
            out[key] = obj
    return out


def principal(event):
    ident = event.get("userIdentity") or {}
    return (ident.get("arn") or ident.get("invokedBy")
            or f"{ident.get('accountId', 'unknown')}@{event.get('sourceIPAddress')}")


def instance_of(event):
    """Instance id when the caller is an EC2 instance-role session, else None."""
    ident = event.get("userIdentity") or {}
    session = (ident.get("arn") or "").rsplit("/", 1)[-1]
    return session if ident.get("type") == "AssumedRole" and session.startswith("i-") else None


def is_external(ip, owned):
    """True for an IP outside the owned ranges. AWS service names ("ssm.amazonaws.com") are not IPs."""
    try:
        addr = ipaddress.ip_address(ip or "")
    except ValueError:
        return False
    return not any(addr in ipaddress.ip_network(n) for n in owned)
