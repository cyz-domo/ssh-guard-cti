"use strict";

const REPO_URL = "https://github.com/cyz-domo/ssh-guard-cti";
const SCENARIO_LABEL = {
  "ssh-brute-force": "SSH 暴力破解",
  "ssh-slow-brute-force": "SSH 慢速爆破",
  "ssh-user-enumeration": "用户名枚举",
  "ssh-preauth-probe": "认证前探测",
  "ssh-connection-scan": "连接扫描",
  "ssh-repeat-offender": "长期惯犯",
};
const SVG_NS = "http://www.w3.org/2000/svg";

const state = {
  summary: null,
  items: [],
  filtered: [],
  q: "",
  tier: "all",
  family: "all",
  scenario: null,
  provider: null,
  country: null,
  asn: null,
  sort: "conf",
  page: 1,
  pageSize: 50,
};

const $ = (id) => document.getElementById(id);
const fmtNum = (n) => new Intl.NumberFormat("zh-CN").format(n || 0);

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = String(text);
  return n;
}

function svgEl(tag, attrs) {
  const n = document.createElementNS(SVG_NS, tag);
  Object.entries(attrs || {}).forEach(([k, v]) => n.setAttribute(k, String(v)));
  return n;
}

let toastTimer = null;
function toast(msg) {
  const t = $("toast");
  t.textContent = msg;
  t.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove("show"), 2000);
}

async function copyText(text, msg = "已复制") {
  try {
    await navigator.clipboard.writeText(text);
  } catch (_) {
    const ta = document.createElement("textarea");
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
  }
  toast(msg);
}

function downloadBlob(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

function fmtIsoLocal(iso) {
  if (!iso) return "—";
  try {
    return new Intl.DateTimeFormat("zh-CN", {
      year: "numeric", month: "2-digit", day: "2-digit",
      hour: "2-digit", minute: "2-digit", hour12: false,
    }).format(new Date(iso));
  } catch (_) { return iso; }
}

/* ---------- Theme ---------- */
function applyTheme(t) {
  document.documentElement.dataset.theme = t === "light" ? "light" : "dark";
  try { localStorage.setItem("ssh-guard-cti-theme", document.documentElement.dataset.theme); } catch (_) {}
}
function initTheme() {
  let saved = "dark";
  try { saved = localStorage.getItem("ssh-guard-cti-theme") || "dark"; } catch (_) {}
  applyTheme(saved);
}

/* ---------- Render Summary / Charts / Ranks ---------- */
function renderSummary() {
  const s = state.summary;
  const c = s.counts;
  const p = s.policy;

  $("updated-label").textContent = "最近自动聚合：" + fmtIsoLocal(s.generated_at) + " · MIT 开源 · 社区自治";
  $("k-high").textContent = fmtNum(c.high);
  $("k-high-sub").textContent = "占活跃总数 " + (c.total ? Math.round((c.high / c.total) * 100) : 0) + "%";
  $("k-watch").textContent = fmtNum(c.watch);
  $("k-total").textContent = fmtNum(c.total);
  $("k-proto-sub").textContent = "IPv4 " + fmtNum(c.ipv4) + " · IPv6 " + fmtNum(c.ipv6);
  $("k-nodes").textContent = fmtNum(c.nodes);
  $("k-nodes-sub").textContent = "认证核心节点 " + fmtNum(c.core_nodes) + " 个";
  $("k-ttl").textContent = p.ttl_days + " 天";
  $("k-policy-sub").textContent = "Never-List " + fmtNum(p.never_list_entries) + " 条保护";
  $("g-quorum").textContent = String(p.community_quorum);
  $("g-ttl").textContent = String(p.ttl_days);

  renderChart(s.daily || []);
  renderScenarioAndProviderPills(s);
  renderRanks(s);
  renderNodes(s.nodes || []);
  renderFeedsCard(c);
}

function renderChart(daily) {
  const wrap = $("chart-wrap");
  wrap.textContent = "";
  if (!daily.length) { wrap.appendChild(el("div", "empty", "暂无趋势数据")); return; }
  const vals = daily.map((d) => d.active || 0);
  const rawMax = Math.max(1, ...vals);
  const maxVal = rawMax <= 4 ? 4 : Math.ceil(rawMax / 4) * 4;
  const today = daily[daily.length - 1].date;

  const W = 620, H = 174, mL = 36, mR = 10, mT = 18, mB = 22;
  const pW = W - mL - mR, pH = H - mT - mB;
  const svg = svgEl("svg", { class: "chart-svg", viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none" });

  [0, 0.5, 1].forEach((r) => {
    const y = mT + pH * (1 - r);
    svg.appendChild(svgEl("line", { x1: mL, y1: y, x2: W - mR, y2: y, class: "chart-grid" }));
    const t = svgEl("text", { x: mL - 6, y: y + 3, "text-anchor": "end", class: "chart-axis" });
    t.textContent = fmtNum(Math.round(maxVal * r));
    svg.appendChild(t);
  });

  const colW = pW / daily.length;
  const barW = Math.max(12, Math.min(26, colW * 0.56));
  daily.forEach((d, i) => {
    const val = d.active || 0;
    const h = val > 0 ? Math.max(4, (val / maxVal) * pH) : 2;
    const cx = mL + i * colW + colW / 2;
    const y = mT + pH - h;
    const isToday = d.date === today;
    svg.appendChild(svgEl("rect", { x: cx - barW / 2, y, width: barW, height: h, rx: 4, ry: 4, class: "chart-bar" + (isToday ? " today" : "") }));
    if (val > 0 && (isToday || val === rawMax)) {
      const vt = svgEl("text", { x: cx, y: Math.max(11, y - 4), class: "chart-val" });
      vt.textContent = fmtNum(val);
      svg.appendChild(vt);
    }
    const lb = svgEl("text", { x: cx, y: H - 5, class: "chart-lbl" });
    lb.textContent = d.label;
    svg.appendChild(lb);
  });
  wrap.appendChild(svg);
}

function renderScenarioAndProviderPills(s) {
  const scBox = $("scenario-pills");
  scBox.textContent = "";
  (s.scenarios || []).forEach((sc) => {
    const btn = el("button", "stat-pill" + (state.scenario === sc.id ? " active" : ""));
    btn.type = "button";
    btn.appendChild(el("span", "", sc.title));
    btn.appendChild(el("b", "", fmtNum(sc.count)));
    btn.addEventListener("click", () => {
      state.scenario = state.scenario === sc.id ? null : sc.id;
      renderScenarioAndProviderPills(state.summary);
      applyFilters(true);
      $("explorer").scrollIntoView({ behavior: "smooth", block: "start" });
    });
    scBox.appendChild(btn);
  });

  const prBox = $("provider-pills");
  prBox.textContent = "";
  (s.provider_types || []).forEach((pt) => {
    const btn = el("button", "stat-pill" + (state.provider === pt.type ? " active" : ""));
    btn.type = "button";
    btn.appendChild(el("span", "", pt.label));
    btn.appendChild(el("b", "", fmtNum(pt.count)));
    btn.addEventListener("click", () => {
      state.provider = state.provider === pt.type ? null : pt.type;
      renderScenarioAndProviderPills(state.summary);
      applyFilters(true);
      $("explorer").scrollIntoView({ behavior: "smooth", block: "start" });
    });
    prBox.appendChild(btn);
  });
}

function renderRanks(s) {
  const cBox = $("country-list");
  cBox.textContent = "";
  const countries = s.top_countries || [];
  if (!countries.length) {
    cBox.appendChild(el("div", "empty", "暂无地理分布数据"));
  } else {
    const maxC = Math.max(1, ...countries.map((x) => x.count));
    countries.forEach((c) => {
      const btn = el("button", "rank-row" + (state.country && state.country.cc === c.cc ? " active" : ""));
      btn.type = "button";
      const top = el("div", "rank-top");
      const left = el("span", "rank-title");
      left.appendChild(el("span", "badge b-gray mono", c.cc));
      left.appendChild(el("span", "", c.country));
      top.appendChild(left);
      top.appendChild(el("span", "num muted", fmtNum(c.count) + " IP (高置信 " + fmtNum(c.high) + ")"));
      btn.appendChild(top);
      const bar = el("progress", "bar");
      bar.max = maxC;
      bar.value = c.count;
      btn.appendChild(bar);
      btn.addEventListener("click", () => {
        state.country = (state.country && state.country.cc === c.cc) ? null : { cc: c.cc, country: c.country };
        renderRanks(state.summary);
        applyFilters(true);
        $("explorer").scrollIntoView({ behavior: "smooth", block: "start" });
      });
      cBox.appendChild(btn);
    });
  }

  const aBox = $("asn-list");
  aBox.textContent = "";
  const asns = s.top_asns || [];
  if (!asns.length) {
    aBox.appendChild(el("div", "empty", "暂无供应商分布数据"));
  } else {
    const maxA = Math.max(1, ...asns.map((x) => x.count));
    asns.forEach((a) => {
      const btn = el("button", "rank-row" + (state.asn && String(state.asn.num) === String(a.num) ? " active" : ""));
      btn.type = "button";
      const top = el("div", "rank-top");
      const left = el("span", "rank-title");
      left.appendChild(el("span", "badge b-purple", a.type_label));
      left.appendChild(el("span", "", (a.num ? "AS" + a.num + " · " : "") + a.org));
      top.appendChild(left);
      top.appendChild(el("span", "num muted", fmtNum(a.count) + " IP"));
      btn.appendChild(top);
      const bar = el("progress", "bar");
      bar.max = maxA;
      bar.value = a.count;
      btn.appendChild(bar);
      btn.addEventListener("click", () => {
        state.asn = (state.asn && String(state.asn.num) === String(a.num)) ? null : { num: a.num, org: a.org };
        renderRanks(state.summary);
        applyFilters(true);
        $("explorer").scrollIntoView({ behavior: "smooth", block: "start" });
      });
      aBox.appendChild(btn);
    });
  }
}

function renderNodes(nodes) {
  const box = $("nodes-list");
  box.textContent = "";
  if (!nodes.length) {
    box.appendChild(el("div", "empty", "暂无贡献节点"));
    return;
  }
  nodes.forEach((n) => {
    const row = el("div", "node-row");
    const left = el("div", "badges");
    left.appendChild(el("span", "mono", n.node_id));
    left.appendChild(el("span", "badge " + (n.tier === "core" ? "b-green" : "b-blue"), n.tier === "core" ? "认证核心节点" : "社区节点"));
    left.appendChild(el("span", "badge b-gray", n.region || "Global"));
    row.appendChild(left);
    row.appendChild(el("span", "muted num", "贡献 " + fmtNum(n.active_ips) + " IP · " + fmtIsoLocal(n.updated_at)));
    box.appendChild(row);
  });
}

function renderFeedsCard(counts) {
  const base = window.location.origin + window.location.pathname.replace(/\/[^/]*$/, "/");
  const feeds = [
    { name: "高置信黑库 (双栈 TXT)", file: "feeds/high-confidence.txt", desc: "核心节点高危或 ≥2 节点共识，推荐直接订阅", count: counts.high + " IP" },
    { name: "高置信 IPv4 (TXT)", file: "feeds/high-confidence-v4.txt", desc: "仅 IPv4，适合 iptables / ipset / 硬件防火墙", count: "IPv4" },
    { name: "高置信 IPv6 (TXT)", file: "feeds/high-confidence-v6.txt", desc: "仅 IPv6，适合 ip6tables / nftables", count: "IPv6" },
    { name: "社区全量活跃 (TXT)", file: "feeds/community-all.txt", desc: "含高置信与社区观察池全部活跃攻击 IP", count: counts.total + " IP" },
    { name: "完整结构化表格 (CSV)", file: "feeds/blocklist.csv", desc: "含置信度、场景、国家、ASN、过期时间，Excel 友好", count: "CSV" },
    { name: "结构化数据接口 (JSON)", file: "feeds/blocklist.json", desc: "完整机器可读 JSON，适合 SIEM 与二次分析", count: "JSON" },
  ];
  const grid = $("feeds-grid");
  grid.textContent = "";
  feeds.forEach((f) => {
    const url = base + f.file;
    const card = el("div", "feed-item");
    const top = el("div", "feed-top");
    top.appendChild(el("span", "", f.name));
    top.appendChild(el("span", "badge b-blue", f.count));
    card.appendChild(top);
    card.appendChild(el("div", "feed-desc", f.desc));
    const urlDiv = el("div", "feed-url", url);
    urlDiv.title = url;
    card.appendChild(urlDiv);
    const acts = el("div", "feed-acts");
    const cp = el("button", "mini-btn", "复制订阅链接");
    cp.type = "button";
    cp.addEventListener("click", () => copyText(url, "订阅链接已复制"));
    const dl = el("a", "mini-btn", "直接打开/下载");
    dl.href = f.file;
    dl.target = "_blank";
    dl.rel = "noopener noreferrer";
    acts.appendChild(cp);
    acts.appendChild(dl);
    card.appendChild(acts);
    grid.appendChild(card);
  });
  $("curl-snippet").textContent = "curl -fsSL " + base + "feeds/high-confidence.txt | grep -v '^#'";
}

/* ---------- Explorer Filtering & Table ---------- */
function renderContextBar() {
  const bar = $("ctx-bar");
  bar.textContent = "";
  const pills = [];
  if (state.scenario) pills.push(["场景：" + (SCENARIO_LABEL[state.scenario] || state.scenario), () => { state.scenario = null; renderScenarioAndProviderPills(state.summary); applyFilters(true); }]);
  if (state.provider) pills.push(["供应商类型：" + state.provider, () => { state.provider = null; renderScenarioAndProviderPills(state.summary); applyFilters(true); }]);
  if (state.country) pills.push(["国家：" + state.country.country + " (" + state.country.cc + ")", () => { state.country = null; renderRanks(state.summary); applyFilters(true); }]);
  if (state.asn) pills.push(["ASN：AS" + state.asn.num + " " + state.asn.org, () => { state.asn = null; renderRanks(state.summary); applyFilters(true); }]);
  if (!pills.length) { bar.classList.add("hidden"); return; }
  bar.classList.remove("hidden");
  bar.appendChild(el("span", "muted", "联动筛选："));
  pills.forEach(([txt, fn]) => {
    const p = el("span", "ctx-pill");
    p.appendChild(document.createTextNode(txt));
    const x = el("button", "", "×");
    x.type = "button";
    x.addEventListener("click", fn);
    p.appendChild(x);
    bar.appendChild(p);
  });
}

function matches(it) {
  if (state.tier !== "all" && it.tier !== state.tier) return false;
  if (state.family !== "all" && String(it.v) !== state.family) return false;
  if (state.scenario && !(it.scenarios || []).includes(state.scenario)) return false;
  if (state.provider && (!it.asn || it.asn.type !== state.provider)) return false;
  if (state.country && (!it.geo || it.geo.cc !== state.country.cc)) return false;
  if (state.asn && (!it.asn || String(it.asn.num) !== String(state.asn.num))) return false;
  if (!state.q) return true;
  const q = state.q.toLowerCase();
  if (it.ip.toLowerCase().includes(q)) return true;
  if (it.geo && ((it.geo.label || "").toLowerCase().includes(q) || (it.geo.cc || "").toLowerCase() === q)) return true;
  if (it.asn && ((it.asn.org || "").toLowerCase().includes(q) || (it.asn.num && ("as" + it.asn.num).includes(q)))) return true;
  return (it.scenarios || []).some((s) => s.includes(q) || (SCENARIO_LABEL[s] || "").toLowerCase().includes(q));
}

function applyFilters(resetPage = false) {
  const all = state.items;
  $("n-all").textContent = fmtNum(all.length);
  $("n-high").textContent = fmtNum(all.filter((x) => x.tier === "high").length);
  $("n-watch").textContent = fmtNum(all.filter((x) => x.tier === "watch").length);

  const cmp = {
    conf: (a, b) => (b.confidence - a.confidence) || (b.score - a.score),
    score: (a, b) => (b.score - a.score) || (b.confidence - a.confidence),
    last: (a, b) => String(b.last_day).localeCompare(String(a.last_day)) || (b.confidence - a.confidence),
    ip: (a, b) => a.ip.localeCompare(b.ip, undefined, { numeric: true }),
  }[state.sort];

  state.filtered = all.filter(matches).sort(cmp);
  if (resetPage) state.page = 1;
  renderContextBar();
  renderTable();
}

function renderTable() {
  const tbody = $("tbody");
  tbody.textContent = "";
  const total = state.filtered.length;
  const pages = Math.max(1, Math.ceil(total / state.pageSize));
  if (state.page > pages) state.page = pages;
  const start = (state.page - 1) * state.pageSize;
  const slice = state.filtered.slice(start, start + state.pageSize);

  if (!slice.length) {
    const tr = el("tr");
    const td = el("td");
    td.colSpan = 8;
    td.appendChild(el("div", "empty", state.q ? "未在社区活跃黑库中检索到 “" + state.q + "”" : "暂无匹配记录"));
    tr.appendChild(td);
    tbody.appendChild(tr);
  } else {
    const frag = document.createDocumentFragment();
    slice.forEach((it) => {
      const tr = el("tr");
      tr.addEventListener("click", () => openDrawer(it));

      const ipTd = el("td");
      const ipWrap = el("div", "badges");
      ipWrap.appendChild(el("span", "mono", it.ip));
      if (it.v === 6) ipWrap.appendChild(el("span", "badge b-purple", "v6"));
      ipTd.appendChild(ipWrap);
      tr.appendChild(ipTd);

      const tTd = el("td");
      const tWrap = el("div", "badges");
      tWrap.appendChild(el("span", "badge " + (it.tier === "high" ? "b-red" : "b-amber"), it.tier === "high" ? "高置信" : "观察池"));
      tWrap.appendChild(el("span", "badge b-gray num", it.confidence + "%"));
      tTd.appendChild(tWrap);
      tr.appendChild(tTd);

      const gTd = el("td");
      const gCell = el("div", "geo-cell");
      gCell.appendChild(el("div", "geo-main", (it.geo && it.geo.label) || "未知地区"));
      gCell.appendChild(el("div", "geo-sub", it.asn ? ((it.asn.num ? "AS" + it.asn.num + " " : "") + it.asn.org) : "—"));
      gTd.appendChild(gCell);
      tr.appendChild(gTd);

      const scTd = el("td");
      const scBox = el("div", "badges");
      (it.scenarios || []).slice(0, 2).forEach((s) => scBox.appendChild(el("span", "badge b-blue", SCENARIO_LABEL[s] || s)));
      if ((it.scenarios || []).length > 2) scBox.appendChild(el("span", "badge b-gray", "+" + (it.scenarios.length - 2)));
      scTd.appendChild(scBox);
      tr.appendChild(scTd);

      tr.appendChild(el("td", "num muted", it.nodes + " 节点 · 分 " + fmtNum(it.score)));
      tr.appendChild(el("td", "num muted", it.last_day));
      tr.appendChild(el("td", "num dim", it.expires_day));

      const opTd = el("td", "col-op");
      const cp = el("button", "mini-btn", "复制");
      cp.type = "button";
      cp.addEventListener("click", (e) => { e.stopPropagation(); copyText(it.ip, "IP 已复制"); });
      opTd.appendChild(cp);
      tr.appendChild(opTd);

      frag.appendChild(tr);
    });
    tbody.appendChild(frag);
  }

  $("res-count").textContent = fmtNum(total) + " 条";
  $("page-info").textContent = total ? "显示 " + (start + 1) + "–" + Math.min(start + state.pageSize, total) + " / 共 " + fmtNum(total) + " 条" : "0 条";
  $("page-num").textContent = state.page + " / " + pages;
  $("prev-btn").disabled = state.page <= 1;
  $("next-btn").disabled = state.page >= pages;
}

/* ---------- Drawer ---------- */
function openDrawer(it) {
  $("d-ip").textContent = it.ip;
  const b = $("d-badges");
  b.textContent = "";
  b.appendChild(el("span", "badge " + (it.tier === "high" ? "b-red" : "b-amber"), it.tier === "high" ? "高置信黑库" : "社区观察池"));
  b.appendChild(el("span", "badge b-blue", "置信度 " + it.confidence + "%"));
  b.appendChild(el("span", "badge b-gray", "IPv" + it.v));

  const grid = $("d-stats");
  grid.textContent = "";
  [
    ["命中节点数", fmtNum(it.nodes)],
    ["综合风险分", fmtNum(it.score)],
    ["累计事件", fmtNum(it.events)],
  ].forEach(([k, v]) => {
    const s = el("div", "d-stat");
    s.appendChild(el("div", "k", k));
    s.appendChild(el("div", "v", v));
    grid.appendChild(s);
  });

  const kv = $("d-kv");
  kv.textContent = "";
  [
    ["地理位置", (it.geo && it.geo.label) ? it.geo.label + " (" + it.geo.cc + ")" : "未知"],
    ["供应商/ASN", it.asn ? ((it.asn.num ? "AS" + it.asn.num + " · " : "") + it.asn.org + " [" + it.asn.type_label + "]") : "未知"],
    ["首次上报", it.first_day],
    ["最近上报", it.last_day],
    ["自动过期", it.expires_day + "（若无新上报自动移出）"],
  ].forEach(([k, v]) => {
    kv.appendChild(el("div", "k", k));
    kv.appendChild(el("div", "", v));
  });

  const sc = $("d-scenarios");
  sc.textContent = "";
  (it.scenarios || []).forEach((s) => sc.appendChild(el("span", "badge b-red", SCENARIO_LABEL[s] || s)));

  $("d-f2b").textContent = "sudo fail2ban-client set sshd banip " + it.ip;
  $("d-ipt").textContent = (it.v === 6 ? "sudo ip6tables" : "sudo iptables") + " -I INPUT -s " + it.ip + " -j DROP";

  const ext = $("d-ext");
  ext.textContent = "";
  const enc = encodeURIComponent(it.ip);
  [
    ["AbuseIPDB", "https://www.abuseipdb.com/check/" + enc],
    ["GreyNoise", "https://viz.greynoise.io/ip/" + enc],
    ["VirusTotal", "https://www.virustotal.com/gui/ip-address/" + enc],
    ["Shodan", "https://www.shodan.io/host/" + enc],
    ["BGPView", "https://bgpview.io/ip/" + enc],
  ].forEach(([lbl, href]) => {
    const a = el("a", "ext-link", lbl + " ↗");
    a.href = href;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    ext.appendChild(a);
  });

  $("d-appeal").href = REPO_URL + "/issues/new?template=false-positive.yml&title=" + encodeURIComponent("[Unlist] " + it.ip);

  $("drawer").classList.add("open");
  $("overlay").classList.add("open");
  $("drawer").setAttribute("aria-hidden", "false");
}

function closeDrawer() {
  $("drawer").classList.remove("open");
  $("overlay").classList.remove("open");
  $("drawer").setAttribute("aria-hidden", "true");
}

/* ---------- Boot ---------- */
async function boot() {
  initTheme();
  try {
    const [sumRes, blRes] = await Promise.all([
      fetch("data/summary.json", { cache: "no-cache" }),
      fetch("data/blocklist.json", { cache: "no-cache" }),
    ]);
    if (!sumRes.ok || !blRes.ok) throw new Error("数据加载失败");
    state.summary = await sumRes.json();
    const bl = await blRes.json();
    state.items = bl.items || [];
    renderSummary();
    applyFilters(true);
  } catch (err) {
    const box = $("error");
    box.textContent = "加载社区黑库数据失败：" + err.message;
    box.classList.remove("hidden");
  }
}

$("theme-btn").addEventListener("click", () => applyTheme(document.documentElement.dataset.theme === "light" ? "dark" : "light"));
$("search-form").addEventListener("submit", (e) => {
  e.preventDefault();
  state.q = $("q").value.trim();
  applyFilters(true);
  if (state.q) toast("检索完成：命中 " + fmtNum(state.filtered.length) + " 条");
});
$("q").addEventListener("input", (e) => { state.q = e.target.value.trim(); applyFilters(true); });
$("reset-btn").addEventListener("click", () => {
  $("q").value = "";
  state.q = ""; state.tier = "all"; state.family = "all";
  state.scenario = null; state.provider = null; state.country = null; state.asn = null;
  $("family-sel").value = "all";
  document.querySelectorAll("#tier-chips .chip").forEach((c) => c.classList.toggle("active", c.dataset.tier === "all"));
  if (state.summary) { renderScenarioAndProviderPills(state.summary); renderRanks(state.summary); }
  applyFilters(true);
});
$("tier-chips").addEventListener("click", (e) => {
  const b = e.target.closest(".chip");
  if (!b) return;
  document.querySelectorAll("#tier-chips .chip").forEach((c) => c.classList.toggle("active", c === b));
  state.tier = b.dataset.tier;
  applyFilters(true);
});
document.querySelectorAll("[data-tier-jump]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const t = btn.dataset.tierJump;
    state.tier = t;
    document.querySelectorAll("#tier-chips .chip").forEach((c) => c.classList.toggle("active", c.dataset.tier === t));
    applyFilters(true);
    $("explorer").scrollIntoView({ behavior: "smooth", block: "start" });
  });
});
$("family-sel").addEventListener("change", (e) => { state.family = e.target.value; applyFilters(true); });
$("sort-sel").addEventListener("change", (e) => { state.sort = e.target.value; applyFilters(true); });
$("prev-btn").addEventListener("click", () => { if (state.page > 1) { state.page--; renderTable(); } });
$("next-btn").addEventListener("click", () => {
  const pages = Math.max(1, Math.ceil(state.filtered.length / state.pageSize));
  if (state.page < pages) { state.page++; renderTable(); }
});
$("copy-ips").addEventListener("click", () => copyText(state.filtered.map((x) => x.ip).join("\n"), "已复制 " + fmtNum(state.filtered.length) + " 个 IP"));
$("export-txt").addEventListener("click", () => downloadBlob("ssh-guard-cti-filtered.txt", state.filtered.map((x) => x.ip).join("\n") + "\n", "text/plain;charset=utf-8"));
$("export-csv").addEventListener("click", () => {
  const rows = [["ip", "tier", "confidence", "nodes", "score", "scenarios", "country", "asn", "org", "first_day", "last_day", "expires_day"]];
  state.filtered.forEach((x) => rows.push([
    x.ip, x.tier, x.confidence, x.nodes, x.score, (x.scenarios || []).join(";"),
    (x.geo && x.geo.label) || "", (x.asn && x.asn.num) || "", (x.asn && x.asn.org) || "",
    x.first_day, x.last_day, x.expires_day,
  ]));
  const csv = rows.map((r) => r.map((v) => '"' + String(v).replace(/"/g, '""') + '"').join(",")).join("\n") + "\n";
  downloadBlob("ssh-guard-cti-filtered.csv", csv, "text/csv;charset=utf-8");
});
$("copy-curl").addEventListener("click", () => copyText($("curl-snippet").textContent, "命令已复制"));
$("drawer-close").addEventListener("click", closeDrawer);
$("overlay").addEventListener("click", closeDrawer);
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });
$("d-copy-f2b").addEventListener("click", () => copyText($("d-f2b").textContent, "命令已复制"));
$("d-copy-ipt").addEventListener("click", () => copyText($("d-ipt").textContent, "命令已复制"));

boot();
