#!/usr/bin/env python3
"""Validate, sanitize, and merge an incoming ssh-guard node report into data/reports/<node_id>.json."""

import argparse
import ipaddress
import json
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPORTS_DIR = ROOT / "data" / "reports"
POLICY_DIR = ROOT / "policy"

NODE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
ALLOWED_SCENARIOS = {
    "ssh-brute-force",
    "ssh-slow-brute-force",
    "ssh-user-enumeration",
    "ssh-preauth-probe",
    "ssh-connection-scan",
    "ssh-repeat-offender",
}
MAX_IPS_PER_NODE = 5000


def load_never_nets():
    nets = []
    path = POLICY_DIR / "never_list.txt"
    if not path.exists():
        return nets
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            nets.append(ipaddress.ip_network(line, strict=False))
        except ValueError:
            pass
    return nets


def norm_global_ip(raw, never_nets):
    try:
        addr = ipaddress.ip_address(str(raw or "").strip().strip("[]"))
    except ValueError:
        return None
    if not addr.is_global:
        return None
    if any(addr in net for net in never_nets):
        return None
    return str(addr)


def sanitize_day(val, fallback_day):
    s = str(val or "").strip()[:10]
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        return s
    return fallback_day


def ingest_payload(payload, replace_snapshot=False):
    if not isinstance(payload, dict):
        raise ValueError("payload must be a JSON object")
    node_id = str(payload.get("node_id") or "").strip().lower()
    if not NODE_ID_RE.match(node_id):
        raise ValueError(f"invalid node_id: {node_id!r}")

    records = payload.get("records")
    if not isinstance(records, list):
        raise ValueError("records must be a list")

    never_nets = load_never_nets()
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    today = now_iso[:10]

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    target = REPORTS_DIR / f"{node_id}.json"

    existing = {}
    if not replace_snapshot and target.exists():
        try:
            old = json.loads(target.read_text(encoding="utf-8"))
            for item in old.get("records") or []:
                if isinstance(item, dict) and item.get("ip"):
                    existing[item["ip"]] = item
        except (OSError, ValueError):
            pass

    accepted = 0
    rejected = 0
    for rec in records:
        if not isinstance(rec, dict):
            rejected += 1
            continue
        ip = norm_global_ip(rec.get("ip"), never_nets)
        if not ip:
            rejected += 1
            continue
        scenarios = sorted({
            str(s) for s in (rec.get("scenarios") or [])
            if str(s) in ALLOWED_SCENARIOS
        })
        if not scenarios:
            rejected += 1
            continue
        try:
            score = max(0, min(100000, int(rec.get("score") or 0)))
            events = max(1, min(1000000, int(rec.get("events") or 1)))
        except (TypeError, ValueError):
            score, events = 0, 1
        first_day = sanitize_day(rec.get("first_day"), today)
        last_day = sanitize_day(rec.get("last_day"), today)

        prev = existing.get(ip)
        if prev:
            first_day = min(prev.get("first_day", first_day), first_day)
            last_day = max(prev.get("last_day", last_day), last_day)
            scenarios = sorted(set(prev.get("scenarios", [])) | set(scenarios))
            score = max(int(prev.get("score", 0)), score)
            events = max(int(prev.get("events", 0)), events)

        existing[ip] = {
            "ip": ip,
            "scenarios": scenarios,
            "score": score,
            "events": events,
            "first_day": first_day,
            "last_day": last_day,
            "reported_at": now_iso,
        }
        accepted += 1

    # Cap per-node records by most recent last_day then score
    merged = sorted(
        existing.values(),
        key=lambda x: (x.get("last_day", ""), int(x.get("score", 0)), x["ip"]),
        reverse=True,
    )[:MAX_IPS_PER_NODE]

    out = {
        "schema_version": 1,
        "node_id": node_id,
        "updated_at": now_iso,
        "record_count": len(merged),
        "records": merged,
    }
    tmp = target.with_name(target.name + ".tmp")
    tmp.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(target)
    return node_id, accepted, rejected, len(merged)


def main():
    parser = argparse.ArgumentParser(description="Ingest a sanitized ssh-guard report payload")
    parser.add_argument("--input", required=True, help="path to JSON payload file (or '-' for stdin)")
    parser.add_argument("--replace", action="store_true", help="replace existing snapshot for this node")
    args = parser.parse_args()

    raw = sys.stdin.read() if args.input == "-" else Path(args.input).read_text(encoding="utf-8")
    payload = json.loads(raw)
    node_id, accepted, rejected, total = ingest_payload(payload, replace_snapshot=args.replace)
    print(f"ingested node={node_id} accepted={accepted} rejected={rejected} total_stored={total}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
