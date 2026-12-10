# SSH Guard CTI

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Portal](https://img.shields.io/badge/GitHub%20Pages-Live%20Portal-38bdf8)](https://cyz-domo.github.io/ssh-guard-cti/)
[![Feeds](https://img.shields.io/badge/Feeds-IPv4%20%2F%20IPv6%20%2F%20CSV%20%2F%20JSON-blue)](https://cyz-domo.github.io/ssh-guard-cti/#feeds)

**English** | [简体中文](README.zh-CN.md)

**Community-driven, self-governed SSH attacker IP threat intelligence feed & public portal**, powered by [ssh-guard](https://github.com/cyz-domo/ssh-guard) and GitHub Actions / GitHub Pages.

- **Public Portal & Explorer**: https://cyz-domo.github.io/ssh-guard-cti/
- **Zero-Cost, Transparent Governance**: Every ingestion rule, never-list safeguard, node contribution, and appeal is auditable in Git.

## Machine-Readable Subscriptions

| Feed | URL | Description |
|---|---|---|
| High-Confidence (Dual-Stack) | `https://cyz-domo.github.io/ssh-guard-cti/feeds/high-confidence.txt` | Core-verified or multi-node consensus attackers (recommended) |
| High-Confidence (IPv4) | `https://cyz-domo.github.io/ssh-guard-cti/feeds/high-confidence-v4.txt` | IPv4-only plain IP list |
| High-Confidence (IPv6) | `https://cyz-domo.github.io/ssh-guard-cti/feeds/high-confidence-v6.txt` | IPv6-only plain IP list |
| Community All (High + Watch) | `https://cyz-domo.github.io/ssh-guard-cti/feeds/community-all.txt` | Includes single-node community watchlist |
| Structured CSV | `https://cyz-domo.github.io/ssh-guard-cti/feeds/blocklist.csv` | Full metadata: confidence, scenarios, GeoIP, ASN, expiry |
| Structured JSON | `https://cyz-domo.github.io/ssh-guard-cti/feeds/blocklist.json` | Machine-readable JSON feed |

## Anti-Poisoning & Governance Rules

1. **Tiered Consensus**: An IP enters `high-confidence` only if reported by a verified `core` node with severe/repeat behavior OR corroborated by `>= 2` independent community nodes. Single community reports remain in `watch`.
2. **Hardened Never-List** ([policy/never_list.txt](policy/never_list.txt)): Private, loopback, documentation, public DNS (`1.1.1.1`, `8.8.8.8`, `223.5.5.5`, etc.), and appealed IPs ([policy/unlisted.json](policy/unlisted.json)) are strictly excluded.
3. **14-Day Sliding TTL**: IPs with no fresh attack sightings for 14 days automatically expire and are pruned to protect recycled residential IPs.
4. **Privacy-First Reporting**: Nodes only submit `{attacker_public_ip, scenarios, score, events, first_day, last_day, anonymous_node_id}` — never hostnames, sensor IPs, whitelists, or attempted usernames.

## Contributing & Appeals

- **Report a False Positive**: Open a [False Positive Unlist Issue](https://github.com/cyz-domo/ssh-guard-cti/issues/new?template=false-positive.yml).
- **Contribute Sensor Signals**: Open a [Node Onboarding Issue](https://github.com/cyz-domo/ssh-guard-cti/issues/new?template=node-onboarding.yml) and enable the optional `ssh-guard-report` client from [ssh-guard](https://github.com/cyz-domo/ssh-guard).
- **Open Community Gateway**: Ready-to-deploy Cloudflare Worker template is provided in [`worker/`](worker/).

## License

[MIT](LICENSE)
