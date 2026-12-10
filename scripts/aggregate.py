#!/usr/bin/env python3
"""Aggregate multi-node sanitized reports, apply anti-poisoning & TTL aging, enrich GeoIP/ASN, and build GitHub Pages feeds."""

import argparse
import csv
import ipaddress
import json
import re
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    import maxminddb
except ImportError:
    maxminddb = None

ROOT = Path(__file__).resolve().parent.parent
REPORTS_DIR = ROOT / "data" / "reports"
POLICY_DIR = ROOT / "policy"
SITE_DIR = ROOT / "site"
SITE_DATA_DIR = SITE_DIR / "data"
SITE_FEEDS_DIR = SITE_DIR / "feeds"

SCENARIO_TITLES = {
    "ssh-brute-force": "SSH 暴力破解",
    "ssh-slow-brute-force": "SSH 慢速爆破",
    "ssh-user-enumeration": "用户名枚举",
    "ssh-preauth-probe": "认证前探测",
    "ssh-connection-scan": "连接扫描",
    "ssh-repeat-offender": "长期惯犯",
}

PROVIDER_LABELS = {
    "cloud": "云厂商/机房",
    "isp": "运营商/宽带",
    "scanner": "测绘/扫描器",
    "edu": "教育/科研",
    "other": "其他网络",
}

RE_SCANNER = re.compile(r"\b(shodan|censys|shadowserver|stretchoid|binaryedge|onyphe|rapid7|qualys|palo alto|internet-measurement|leakix|driftnet)\b", re.I)
RE_CLOUD = re.compile(r"\b(amazon|aws|google|microsoft|azure|digitalocean|alibaba|aliyun|tencent|huawei|oracle|vultr|linode|akamai|hetzner|ovh|contabo|scaleway|leaseweb|choopa|m247|hostinger|kamatera|serverion|colocrossing|racknerd|ucloud|bytedance|cloudflare|fastly|datacamp|equinix|softlayer|rackspace|upcloud|ionos|strato|hostwinds|interserver|frantech|buyvm|psychz|quadranet|zenlayer|g-core|gcore|aeza|selectel|timeweb|hosting|datacenter|data center|vps|cloud|server|colocation|colo)\b", re.I)
RE_EDU = re.compile(r"\b(university|college|institute|academy|academic|school|cernet|research|campus|edu|sciencenet|geant|janet|internet2)\b", re.I)
RE_ISP = re.compile(r"\b(chinanet|chinatelecom|china telecom|china unicom|china169|china mobile|cmcc|telecom|broadband|comcast|at&t|verizon|ntt|kddi|softbank|deutsche telekom|orange|telefonica|vodafone|charter|spectrum|cox|bt plc|virgin media|swisscom|telia|telenor|bell canada|rogers|telus|rostelecom|mts|beeline|megafon|jio|airtel|bsnl|viettel|vnpt|fpt|telkom|indosat|singtel|kt corp|sk broadband|chunghwa|hinet|isp|cable|fiber|fibre|mobile|wireless|communications)\b", re.I)


def classify_provider(org):
    if not org:
        return "other", PROVIDER_LABELS["other"]
    if RE_SCANNER.search(org):
        return "scanner", PROVIDER_LABELS["scanner"]
    if RE_CLOUD.search(org):
        return "cloud", PROVIDER_LABELS["cloud"]
    if RE_EDU.search(org):
        return "edu", PROVIDER_LABELS["edu"]
    if RE_ISP.search(org):
        return "isp", PROVIDER_LABELS["isp"]
    return "other", PROVIDER_LABELS["other"]


def load_never_nets():
    nets = []
    path = POLICY_DIR / "never_list.txt"
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            try:
                nets.append(ipaddress.ip_network(line, strict=False))
            except ValueError:
                pass
    return nets


def load_unlisted(now_ts):
    ips = set()
    path = POLICY_DIR / "unlisted.json"
    if not path.exists():
        return ips
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        for entry in data.get("entries") or []:
            exp = entry.get("expires_at")
            if exp and int(exp) <= now_ts:
                continue
            try:
                ips.add(str(ipaddress.ip_address(str(entry.get("ip") or "").strip())))
            except ValueError:
                pass
    except (OSError, ValueError):
        pass
    return ips


def load_policy():
    default = {
        "ttl_days": 14,
        "community_quorum": 2,
        "core_min_score": 15,
        "core_direct_scenarios": ["ssh-repeat-offender", "ssh-brute-force", "ssh-slow-brute-force"],
        "nodes": {},
    }
    path = POLICY_DIR / "trusted_nodes.json"
    if not path.exists():
        return default
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        default.update(data)
    except (OSError, ValueError):
        pass
    return default


def open_mmdb(path):
    if maxminddb is None or not path or not Path(path).exists():
        return None
    try:
        return maxminddb.open_database(str(path), mode=maxminddb.MODE_MMAP)
    except Exception:
        return None


def pick_name(d):
    if not isinstance(d, dict):
        return ""
    return d.get("zh-CN") or d.get("en") or ""


def enrich_geo_asn(ip, city_reader, asn_reader):
    geo = None
    asn = None
    if city_reader is not None:
        try:
            rec = city_reader.get(ip)
            if isinstance(rec, dict):
                cobj = rec.get("country") or rec.get("registered_country") or {}
                cc = cobj.get("iso_code") or ""
                country = pick_name(cobj.get("names")) or cc
                subdivs = rec.get("subdivisions") or []
                region = pick_name(subdivs[0].get("names")) if subdivs and isinstance(subdivs[0], dict) else ""
                city = pick_name((rec.get("city") or {}).get("names"))
                parts = [p for p in (country, city or region) if p]
                label = " · ".join(dict.fromkeys(parts)) if parts else ""
                if cc or label:
                    geo = {"cc": cc, "country": country, "city": city or region, "label": label}
        except Exception:
            pass
    if asn_reader is not None:
        try:
            rec = asn_reader.get(ip)
            if isinstance(rec, dict):
                num = rec.get("autonomous_system_number")
                org = (rec.get("autonomous_system_organization") or "").strip()
                if num or org:
                    ptype, plabel = classify_provider(org)
                    asn = {"num": int(num) if num else None, "org": org, "type": ptype, "type_label": plabel}
        except Exception:
            pass
    return geo, asn


def parse_day(day_str):
    try:
        return datetime.strptime(str(day_str)[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def main():
    parser = argparse.ArgumentParser(description="Aggregate ssh-guard-cti reports into feeds & Pages data")
    parser.add_argument("--city-mmdb", default="", help="path to GeoLite2-City.mmdb")
    parser.add_argument("--asn-mmdb", default="", help="path to GeoLite2-ASN.mmdb")
    args = parser.parse_args()

    now = datetime.now(timezone.utc)
    now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    now_ts = int(now.timestamp())

    policy = load_policy()
    ttl_days = int(policy.get("ttl_days", 14))
    quorum = int(policy.get("community_quorum", 2))
    core_min_score = int(policy.get("core_min_score", 15))
    core_direct_scenarios = set(policy.get("core_direct_scenarios") or [])
    trusted_nodes = policy.get("nodes") or {}
    cutoff_dt = now - timedelta(days=ttl_days)

    never_nets = load_never_nets()
    unlisted_ips = load_unlisted(now_ts)

    city_reader = open_mmdb(args.city_mmdb)
    asn_reader = open_mmdb(args.asn_mmdb)

    agg = {}
    node_stats = []
    filtered_never = 0
    expired_count = 0

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    for path in sorted(REPORTS_DIR.glob("*.json")):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        node_id = str(doc.get("node_id") or path.stem).strip().lower()
        node_meta = trusted_nodes.get(node_id) or {"tier": "community", "region": "Community"}
        node_tier = node_meta.get("tier", "community")
        active_for_node = 0

        for rec in doc.get("records") or []:
            raw_ip = str(rec.get("ip") or "").strip()
            try:
                addr = ipaddress.ip_address(raw_ip)
            except ValueError:
                continue
            ip = str(addr)
            if not addr.is_global or ip in unlisted_ips or any(addr in net for net in never_nets):
                filtered_never += 1
                continue

            last_dt = parse_day(rec.get("last_day")) or now
            if last_dt < cutoff_dt:
                expired_count += 1
                continue

            first_day = str(rec.get("first_day") or last_dt.strftime("%Y-%m-%d"))[:10]
            last_day = last_dt.strftime("%Y-%m-%d")
            scenarios = [s for s in (rec.get("scenarios") or []) if s in SCENARIO_TITLES]
            if not scenarios:
                continue
            score = int(rec.get("score") or 0)
            events = int(rec.get("events") or 1)
            active_for_node += 1

            entry = agg.get(ip)
            if entry is None:
                entry = agg[ip] = {
                    "ip": ip,
                    "v": addr.version,
                    "nodes": set(),
                    "core_nodes": set(),
                    "scenarios": set(),
                    "max_score": 0,
                    "total_events": 0,
                    "first_day": first_day,
                    "last_day": last_day,
                }
            entry["nodes"].add(node_id)
            if node_tier == "core":
                entry["core_nodes"].add(node_id)
            entry["scenarios"].update(scenarios)
            entry["max_score"] = max(entry["max_score"], score)
            entry["total_events"] += events
            if first_day < entry["first_day"]:
                entry["first_day"] = first_day
            if last_day > entry["last_day"]:
                entry["last_day"] = last_day

        node_stats.append({
            "node_id": node_id,
            "tier": node_tier,
            "region": node_meta.get("region", "Community"),
            "updated_at": doc.get("updated_at"),
            "active_ips": active_for_node,
        })

    items = []
    country_counts = {}
    asn_counts = {}
    provider_counts = {}
    scenario_counts = Counter()
    daily_active = Counter()
    daily_new = Counter()

    for ip, e in agg.items():
        geo, asn = enrich_geo_asn(ip, city_reader, asn_reader)
        n_nodes = len(e["nodes"])
        n_core = len(e["core_nodes"])
        scenarios_sorted = sorted(e["scenarios"])

        has_core_qual = n_core >= 1 and (
            e["max_score"] >= core_min_score or bool(e["scenarios"] & core_direct_scenarios)
        )
        tier = "high" if (n_nodes >= quorum or has_core_qual) else "watch"

        # Confidence 0..100
        conf = 35
        conf += min(30, n_core * 25 + max(0, n_nodes - 1) * 20)
        conf += min(20, len(scenarios_sorted) * 7)
        conf += min(15, e["max_score"] // 25)
        if tier == "watch":
            conf = min(conf, 65)
        conf = max(10, min(100, conf))

        last_dt = parse_day(e["last_day"]) or now
        expires_day = (last_dt + timedelta(days=ttl_days)).strftime("%Y-%m-%d")

        record = {
            "ip": ip,
            "v": e["v"],
            "tier": tier,
            "confidence": conf,
            "nodes": n_nodes,
            "core_nodes": n_core,
            "scenarios": scenarios_sorted,
            "score": e["max_score"],
            "events": e["total_events"],
            "first_day": e["first_day"],
            "last_day": e["last_day"],
            "expires_day": expires_day,
            "geo": geo,
            "asn": asn,
        }
        items.append(record)

        daily_active[e["last_day"]] += 1
        daily_new[e["first_day"]] += 1
        for sc in scenarios_sorted:
            scenario_counts[sc] += 1

        if geo:
            cc = geo.get("cc") or "??"
            c = country_counts.get(cc)
            if c is None:
                c = country_counts[cc] = {"cc": cc, "country": geo.get("country") or cc, "count": 0, "high": 0}
            c["count"] += 1
            if tier == "high":
                c["high"] += 1
        if asn:
            akey = asn.get("num") or asn.get("org")
            a = asn_counts.get(akey)
            if a is None:
                a = asn_counts[akey] = {
                    "num": asn.get("num"),
                    "org": asn.get("org") or "",
                    "type": asn.get("type") or "other",
                    "type_label": asn.get("type_label") or PROVIDER_LABELS["other"],
                    "count": 0,
                    "high": 0,
                }
            a["count"] += 1
            if tier == "high":
                a["high"] += 1

            pt = asn.get("type") or "other"
            p = provider_counts.get(pt)
            if p is None:
                p = provider_counts[pt] = {"type": pt, "label": PROVIDER_LABELS.get(pt, pt), "count": 0, "high": 0}
            p["count"] += 1
            if tier == "high":
                p["high"] += 1

    items.sort(key=lambda x: (x["tier"] == "high", x["confidence"], x["score"], x["last_day"], x["ip"]), reverse=True)

    high_items = [x for x in items if x["tier"] == "high"]
    high_v4 = [x["ip"] for x in high_items if x["v"] == 4]
    high_v6 = [x["ip"] for x in high_items if x["v"] == 6]
    all_ips = [x["ip"] for x in items]

    # Build 14-day trend
    daily = []
    for offset in range(13, -1, -1):
        day = (now.date() - timedelta(days=offset)).isoformat()
        daily.append({
            "date": day,
            "label": day[5:],
            "active": daily_active.get(day, 0),
            "new": daily_new.get(day, 0),
        })

    SITE_DATA_DIR.mkdir(parents=True, exist_ok=True)
    SITE_FEEDS_DIR.mkdir(parents=True, exist_ok=True)

    header = (
        f"# SSH Guard Community Threat Intelligence (ssh-guard-cti)\n"
        f"# Generated: {now_iso} | TTL: {ttl_days} days | License: MIT\n"
        f"# Portal: https://cyz-domo.github.io/ssh-guard-cti/\n"
    )

    (SITE_FEEDS_DIR / "high-confidence.txt").write_text(
        header + f"# Tier: high-confidence | Count: {len(high_items)}\n" + "\n".join(x["ip"] for x in high_items) + ("\n" if high_items else ""),
        encoding="utf-8",
    )
    (SITE_FEEDS_DIR / "high-confidence-v4.txt").write_text(
        header + f"# Tier: high-confidence (IPv4) | Count: {len(high_v4)}\n" + "\n".join(high_v4) + ("\n" if high_v4 else ""),
        encoding="utf-8",
    )
    (SITE_FEEDS_DIR / "high-confidence-v6.txt").write_text(
        header + f"# Tier: high-confidence (IPv6) | Count: {len(high_v6)}\n" + "\n".join(high_v6) + ("\n" if high_v6 else ""),
        encoding="utf-8",
    )
    (SITE_FEEDS_DIR / "community-all.txt").write_text(
        header + f"# Tier: all active (high + watch) | Count: {len(all_ips)}\n" + "\n".join(all_ips) + ("\n" if all_ips else ""),
        encoding="utf-8",
    )

    # CSV export
    with (SITE_FEEDS_DIR / "blocklist.csv").open("w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["ip", "version", "tier", "confidence", "nodes", "scenarios", "score", "events", "country_code", "country", "city", "asn", "org", "provider_type", "first_day", "last_day", "expires_day"])
        for x in items:
            g = x["geo"] or {}
            a = x["asn"] or {}
            w.writerow([
                x["ip"], x["v"], x["tier"], x["confidence"], x["nodes"],
                ";".join(x["scenarios"]), x["score"], x["events"],
                g.get("cc", ""), g.get("country", ""), g.get("city", ""),
                a.get("num", ""), a.get("org", ""), a.get("type", ""),
                x["first_day"], x["last_day"], x["expires_day"],
            ])

    # JSON feed & site data
    blocklist_doc = {
        "generated_at": now_iso,
        "ttl_days": ttl_days,
        "total": len(items),
        "high_confidence": len(high_items),
        "watch": len(items) - len(high_items),
        "items": items,
    }
    raw_bl = json.dumps(blocklist_doc, ensure_ascii=False, separators=(",", ":"))
    (SITE_FEEDS_DIR / "blocklist.json").write_text(raw_bl, encoding="utf-8")
    (SITE_DATA_DIR / "blocklist.json").write_text(raw_bl, encoding="utf-8")

    summary_doc = {
        "generated_at": now_iso,
        "policy": {
            "ttl_days": ttl_days,
            "community_quorum": quorum,
            "core_min_score": core_min_score,
            "never_list_entries": len(never_nets),
            "unlisted_entries": len(unlisted_ips),
        },
        "counts": {
            "total": len(items),
            "high": len(high_items),
            "watch": len(items) - len(high_items),
            "ipv4": sum(1 for x in items if x["v"] == 4),
            "ipv6": sum(1 for x in items if x["v"] == 6),
            "nodes": len(node_stats),
            "core_nodes": sum(1 for n in node_stats if n["tier"] == "core"),
            "filtered_never": filtered_never,
            "expired_pruned": expired_count,
        },
        "scenarios": [
            {"id": sid, "title": title, "count": scenario_counts.get(sid, 0)}
            for sid, title in SCENARIO_TITLES.items()
        ],
        "daily": daily,
        "top_countries": sorted(country_counts.values(), key=lambda x: (x["count"], x["high"]), reverse=True)[:15],
        "top_asns": sorted(asn_counts.values(), key=lambda x: (x["count"], x["high"]), reverse=True)[:15],
        "provider_types": sorted(provider_counts.values(), key=lambda x: x["count"], reverse=True),
        "nodes": node_stats,
    }
    (SITE_DATA_DIR / "summary.json").write_text(
        json.dumps(summary_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    if city_reader is not None:
        city_reader.close()
    if asn_reader is not None:
        asn_reader.close()

    print(
        f"aggregated total={len(items)} high={len(high_items)} watch={len(items) - len(high_items)} "
        f"v4={len(high_v4)} v6={len(high_v6)} nodes={len(node_stats)} filtered_never={filtered_never} expired={expired_count}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
