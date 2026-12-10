/**
 * SSH Guard CTI - Open Community Reporting Gateway (Cloudflare Worker)
 *
 * Routes:
 *   GET  /           -> gateway info
 *   GET  /healthz    -> liveness check
 *   POST /v1/verify  -> verify node_id + Bearer token without dispatching
 *   POST /v1/report  -> validate, sanitize, rate-limit, and forward to GitHub repository_dispatch
 *
 * Required Secrets (set via `wrangler secret put`):
 *   GITHUB_TOKEN     - Fine-grained PAT with `Contents: Read and write` on GITHUB_REPO
 *   NODE_TOKENS_JSON - JSON object mapping node_id -> secret token, e.g. {"community-01":"sgcti_..."}
 *
 * Vars (wrangler.toml):
 *   GITHUB_REPO      - Target CTI repo, e.g. "cyz-domo/ssh-guard-cti"
 *   RATE_LIMIT_PER_MIN - Max report batches per node per minute (default: 6)
 */

const NODE_ID_RE = /^[a-z0-9][a-z0-9_-]{1,31}$/;
const DAY_RE = /^\d{4}-\d{2}-\d{2}$/;
const MAX_BODY_BYTES = 60 * 1024;
const MAX_RECORDS_PER_BATCH = 200;

const ALLOWED_SCENARIOS = new Set([
  "ssh-brute-force",
  "ssh-slow-brute-force",
  "ssh-user-enumeration",
  "ssh-preauth-probe",
  "ssh-connection-scan",
  "ssh-repeat-offender",
]);

const NEVER_IPS = new Set([
  "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
  "208.67.222.222", "208.67.220.220", "114.114.114.114", "114.114.115.115",
  "223.5.5.5", "223.6.6.6", "119.29.29.29", "180.76.76.76",
  "2606:4700:4700::1111", "2606:4700:4700::1001",
  "2001:4860:4860::8888", "2001:4860:4860::8844",
]);

function jsonRes(obj, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...extraHeaders,
    },
  });
}

/** Constant-time string comparison to avoid timing leaks on Bearer tokens. */
export function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const enc = new TextEncoder();
  const ba = enc.encode(a);
  const bb = enc.encode(b);
  const len = Math.max(ba.length, bb.length);
  let diff = ba.length ^ bb.length;
  for (let i = 0; i < len; i++) {
    diff |= (ba[i] || 0) ^ (bb[i] || 0);
  }
  return diff === 0;
}

/** Check IPv4 and reject private/loopback/CGNAT/link-local/documentation/multicast ranges. */
function isGlobalIPv4(ip) {
  const parts = ip.split(".");
  if (parts.length !== 4) return false;
  const nums = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p) || (p.length > 1 && p.startsWith("0"))) return false;
    const n = Number(p);
    if (n < 0 || n > 255) return false;
    nums.push(n);
  }
  const [a, b, c] = nums;
  if (a === 0 || a === 10 || a === 127) return false;
  if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT
  if (a === 169 && b === 254) return false; // link-local
  if (a === 172 && b >= 16 && b <= 31) return false; // RFC1918
  if (a === 192 && b === 168) return false; // RFC1918
  if (a === 192 && b === 0 && c === 2) return false; // TEST-NET-1
  if (a === 198 && b === 51 && c === 100) return false; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return false; // TEST-NET-3
  if (a === 198 && (b === 18 || b === 19)) return false; // benchmark
  if (a >= 224) return false; // multicast & reserved
  return true;
}

/** Basic IPv6 syntax + global unicast check (rejects ::1, fe80::/10, fc00::/7, ff00::/8, 2001:db8::/32). */
function isGlobalIPv6(ip) {
  if (!ip.includes(":") || ip.length < 3 || ip.length > 45) return false;
  if (!/^[0-9a-fA-F:]+$/.test(ip)) return false;
  if ((ip.match(/::/g) || []).length > 1) return false;
  const low = ip.toLowerCase();
  if (low === "::" || low === "::1") return false;
  const firstHex = low.split(":")[0];
  if (!firstHex) return false; // ::xxxx non-global / deprecated
  const first = parseInt(firstHex, 16);
  if (Number.isNaN(first) || first > 0xffff) return false;
  if ((first & 0xfe00) === 0xfc00) return false; // fc00::/7 ULA
  if ((first & 0xffc0) === 0xfe80) return false; // fe80::/10 link-local
  if ((first & 0xff00) === 0xff00) return false; // multicast
  if (low.startsWith("2001:db8:") || low.startsWith("2001:0db8:")) return false; // documentation
  return true;
}

export function normalizeAndValidateGlobalIp(raw) {
  const s = String(raw || "").trim().replace(/^\[|\]$/g, "").toLowerCase();
  if (!s || NEVER_IPS.has(s)) return null;
  if (s.includes(":")) {
    return isGlobalIPv6(s) ? s : null;
  }
  return isGlobalIPv4(s) ? s : null;
}

export function sanitizeRecords(rawRecords, todayUtc) {
  const accepted = [];
  let dropped = 0;
  const seen = new Set();

  for (const rec of rawRecords) {
    if (!rec || typeof rec !== "object") {
      dropped++;
      continue;
    }
    const ip = normalizeAndValidateGlobalIp(rec.ip);
    if (!ip || seen.has(ip)) {
      dropped++;
      continue;
    }
    const scenarios = Array.from(
      new Set((Array.isArray(rec.scenarios) ? rec.scenarios : []).map(String).filter((s) => ALLOWED_SCENARIOS.has(s)))
    ).sort();
    if (!scenarios.length) {
      dropped++;
      continue;
    }
    const scoreRaw = Number(rec.score ?? 0);
    const eventsRaw = Number(rec.events ?? 1);
    const score = Number.isFinite(scoreRaw) ? Math.max(0, Math.min(100000, Math.floor(scoreRaw))) : 0;
    const events = Number.isFinite(eventsRaw) ? Math.max(1, Math.min(1000000, Math.floor(eventsRaw))) : 1;
    const firstDay = DAY_RE.test(String(rec.first_day || "").slice(0, 10)) ? String(rec.first_day).slice(0, 10) : todayUtc;
    const lastDay = DAY_RE.test(String(rec.last_day || "").slice(0, 10)) ? String(rec.last_day).slice(0, 10) : todayUtc;

    seen.add(ip);
    accepted.push({
      ip,
      scenarios,
      score,
      events,
      first_day: firstDay,
      last_day: lastDay,
    });
  }
  return { accepted, dropped };
}

function loadTokenMap(env) {
  try {
    const parsed = JSON.parse(env.NODE_TOKENS_JSON || "{}");
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch (_) {
    return null;
  }
}

async function checkRateLimit(nodeId, limitPerMin) {
  if (typeof caches === "undefined" || !caches.default) {
    return { allowed: true, remaining: limitPerMin };
  }
  const bucket = Math.floor(Date.now() / 60000);
  const key = new Request(`https://ratelimit.ssh-guard-cti.internal/${encodeURIComponent(nodeId)}/${bucket}`);
  const cache = caches.default;
  const hit = await cache.match(key);
  let count = 0;
  if (hit) {
    count = Number(await hit.text()) || 0;
  }
  if (count >= limitPerMin) {
    return { allowed: false, remaining: 0 };
  }
  const nextCount = count + 1;
  await cache.put(
    key,
    new Response(String(nextCount), {
      headers: { "Cache-Control": "max-age=65" },
    })
  );
  return { allowed: true, remaining: Math.max(0, limitPerMin - nextCount) };
}

export async function handleRequest(request, env, fetchImpl = fetch) {
  const url = new URL(request.url);

  if (request.method === "GET" && (url.pathname === "/" || url.pathname === "/healthz")) {
    return jsonRes({
      ok: true,
      service: "ssh-guard-cti-gateway",
      repo: env.GITHUB_REPO || "cyz-domo/ssh-guard-cti",
      portal: "https://cyz-domo.github.io/ssh-guard-cti/",
      endpoints: ["GET /healthz", "POST /v1/verify", "POST /v1/report"],
    });
  }

  if (request.method !== "POST" || (url.pathname !== "/v1/report" && url.pathname !== "/v1/verify")) {
    return jsonRes({ error: "not found" }, 404);
  }

  const ct = (request.headers.get("Content-Type") || "").split(";")[0].trim().toLowerCase();
  if (ct !== "application/json") {
    return jsonRes({ error: "Content-Type must be application/json" }, 415);
  }

  const auth = request.headers.get("Authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  if (!token) {
    return jsonRes({ error: "missing Bearer token" }, 401);
  }

  const text = await request.text();
  if (text.length === 0 || text.length > MAX_BODY_BYTES) {
    return jsonRes({ error: `payload must be 1..${MAX_BODY_BYTES} bytes` }, 413);
  }

  let body;
  try {
    body = JSON.parse(text);
  } catch (_) {
    return jsonRes({ error: "invalid JSON body" }, 400);
  }

  const nodeId = String(body?.node_id || "").trim().toLowerCase();
  if (!NODE_ID_RE.test(nodeId)) {
    return jsonRes({ error: "invalid node_id format" }, 400);
  }

  const tokenMap = loadTokenMap(env);
  if (tokenMap === null) {
    return jsonRes({ error: "gateway NODE_TOKENS_JSON misconfigured" }, 500);
  }
  const expected = tokenMap[nodeId];
  if (!expected || !safeEqual(token, String(expected))) {
    return jsonRes({ error: "unauthorized node_id or token" }, 403);
  }

  if (url.pathname === "/v1/verify") {
    return jsonRes({ ok: true, node_id: nodeId, repo: env.GITHUB_REPO || "cyz-domo/ssh-guard-cti" }, 200);
  }

  const limitPerMin = Math.max(1, Number(env.RATE_LIMIT_PER_MIN || 6));
  const rl = await checkRateLimit(nodeId, limitPerMin);
  if (!rl.allowed) {
    return jsonRes({ error: "rate limit exceeded, retry next minute" }, 429, { "Retry-After": "60" });
  }

  if (!Array.isArray(body.records) || body.records.length === 0 || body.records.length > MAX_RECORDS_PER_BATCH) {
    return jsonRes({ error: `records must contain 1..${MAX_RECORDS_PER_BATCH} items` }, 400);
  }

  const todayUtc = new Date().toISOString().slice(0, 10);
  const { accepted, dropped } = sanitizeRecords(body.records, todayUtc);
  if (!accepted.length) {
    return jsonRes({ error: "no valid global attacker records after sanitization", dropped }, 400);
  }

  const ghToken = String(env.GITHUB_TOKEN || "")
    .trim()
    .replace(/^Bearer\s+/i, "")
    .replace(/^["']|["']$/g, "");
  const ghRepo = String(env.GITHUB_REPO || "").trim();
  if (!ghToken || !ghRepo) {
    return jsonRes({ error: "gateway missing GITHUB_TOKEN or GITHUB_REPO" }, 500);
  }
  if (/[\s=]/.test(ghToken)) {
    return jsonRes(
      { error: "GITHUB_TOKEN secret format invalid (contains whitespace or '='); re-set with raw github_pat_..." },
      500
    );
  }

  const dispatchRes = await fetchImpl(`https://api.github.com/repos/${ghRepo}/dispatches`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${ghToken}`,
      Accept: "application/vnd.github+json",
      "User-Agent": "ssh-guard-cti-gateway/1.1",
      "Content-Type": "application/json",
      "X-GitHub-Api-Version": "2022-11-28",
    },
    body: JSON.stringify({
      event_type: "ssh_guard_report",
      client_payload: {
        node_id: nodeId,
        records: accepted,
      },
    }),
  });

  if (!dispatchRes.ok) {
    const detail = (await dispatchRes.text().catch(() => "")).slice(0, 300);
    return jsonRes({ error: "upstream dispatch failed", upstream_status: dispatchRes.status, detail }, 502);
  }

  return jsonRes(
    {
      accepted: true,
      node_id: nodeId,
      count: accepted.length,
      dropped,
      remaining_quota_this_min: rl.remaining,
    },
    202
  );
}

export default {
  fetch(request, env) {
    return handleRequest(request, env);
  },
};
