# SSH Guard CTI

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Portal](https://img.shields.io/badge/GitHub%20Pages-在线公示看板-38bdf8)](https://cyz-domo.github.io/ssh-guard-cti/)
[![Feeds](https://img.shields.io/badge/订阅格式-IPv4%20%2F%20IPv6%20%2F%20CSV%20%2F%20JSON-blue)](https://cyz-domo.github.io/ssh-guard-cti/#feeds)

[English](README.md) | **简体中文**

基于 [ssh-guard](https://github.com/cyz-domo/ssh-guard) 与 GitHub Actions / GitHub Pages 构建的**开源、透明、社区自治的 SSH 攻击 IP 黑库与在线公示看板**。

- **在线公示门户与数据导出**：https://cyz-domo.github.io/ssh-guard-cti/
- **零托管成本 · 全程透明审计**：防投毒白名单、共识规则、节点贡献与误报申诉全部公开在 Git 仓库中。

## 机器直连订阅（CDN 加速）

| 订阅列表 | 地址 | 说明 |
|---|---|---|
| 高置信黑库（双栈 TXT） | `https://cyz-domo.github.io/ssh-guard-cti/feeds/high-confidence.txt` | 核心节点高危或 ≥2 节点共识（推荐直接订阅） |
| 高置信 IPv4（TXT） | `https://cyz-domo.github.io/ssh-guard-cti/feeds/high-confidence-v4.txt` | 仅 IPv4 纯文本列表 |
| 高置信 IPv6（TXT） | `https://cyz-domo.github.io/ssh-guard-cti/feeds/high-confidence-v6.txt` | 仅 IPv6 纯文本列表 |
| 社区全量活跃（TXT） | `https://cyz-domo.github.io/ssh-guard-cti/feeds/community-all.txt` | 包含高置信与观察池全部活跃攻击 IP |
| 结构化表格（CSV） | `https://cyz-domo.github.io/ssh-guard-cti/feeds/blocklist.csv` | 含置信度、场景、归属地、ASN、过期时间 |
| 结构化接口（JSON） | `https://cyz-domo.github.io/ssh-guard-cti/feeds/blocklist.json` | 完整 JSON 数据，适合 SIEM / 二次开发 |

## 防投毒与社区自治机制

1. **分级共识防投毒**：认证核心节点高危命中，或至少 `2` 个独立社区节点共同命中，方可进入 `high-confidence` 高置信黑库；单社区节点上报仅留在 `watch` 观察池。
2. **强保护 Never-List**（[policy/never_list.txt](policy/never_list.txt)）：私网、回环、文档段、知名公共 DNS（`1.1.1.1`、`8.8.8.8`、`223.5.5.5` 等）与误报申诉豁免列表（[policy/unlisted.json](policy/unlisted.json)）强制过滤，杜绝投毒。
3. **14 天滑动 TTL 自动淘汰**：超过 14 天无新攻击上报的 IP 自动过期移出，避免动态宽带 IP 轮换造成长期误伤。
4. **隐私最小化脱敏**：仅上报 `{攻击者公网IP, 命中场景, 风险分, 事件数, 首末日期, 匿名节点ID}`，绝不收集任何主机名、本机 IP、白名单或用户名。

## 参与共建与误报申诉

- **误报申诉移出**：提交 [误报申诉 Issue](https://github.com/cyz-domo/ssh-guard-cti/issues/new?template=false-positive.yml)。
- **接入贡献节点**：提交 [节点接入申请 Issue](https://github.com/cyz-domo/ssh-guard-cti/issues/new?template=node-onboarding.yml)，并在 [ssh-guard](https://github.com/cyz-domo/ssh-guard) 节点上按需启用 `ssh-guard-report`。
- **开放社区上报网关**：仓库 [`worker/`](worker/) 已内置 Cloudflare Worker 网关模板，可用于免 GitHub Token 的大规模开放社区上报。

## License

[MIT](LICENSE)
