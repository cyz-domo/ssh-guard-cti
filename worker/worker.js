/**
 * SSH Guard CTI - Community Reporting Gateway, OAuth Burn-After-Reading Claim & Zero Trust Admin Console.
 */

import { handleAdminRoute } from "./admin.js";
import { cleanGithubToken, jsonRes, safeEqual, sha256Hex } from "./auth.js";
import { handleClaimRoute } from "./claim.js";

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

export { safeEqual };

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
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 192 && b === 0 && c === 2) return false;
  if (a === 198 && b === 51 && c === 100) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  if (a === 198 && (b === 18 || b === 19)) return false;
  if (a >= 224) return false;
  return true;
}

function isGlobalIPv6(ip) {
  if (!ip.includes(":") || ip.length < 3 || ip.length > 45) return false;
  if (!/^[0-9a-fA-F:]+$/.test(ip)) return false;
  if ((ip.match(/::/g) || []).length > 1) return false;
  const low = ip.toLowerCase();
  if (low === "::" || low === "::1") return false;
  const firstHex = low.split(":")[0];
  if (!firstHex) return false;
  const first = parseInt(firstHex, 16);
  if (Number.isNaN(first) || first > 0xffff) return false;
  if ((first & 0xfe00) === 0xfc00) return false;
  if ((first & 0xffc0) === 0xfe80) return false;
  if ((first & 0xff00) === 0xff00) return false;
  if (low.startsWith("2001:db8:") || low.startsWith("2001:0db8:")) return false;
  return true;
}

export function normalizeAndValidateGlobalIp(raw) {
  const s = String(raw || "").trim().replace(/^\[|\]$/g, "").toLowerCase();
  if (!s || NEVER_IPS.has(s)) return null;
  if (s.includes(":")) return isGlobalIPv6(s) ? s : null;
  return isGlobalIPv4(s) ? s : null;
}

export function sanitizeRecords(rawRecords, todayUtc) {
  const accepted = [];
  let dropped = 0;
  const seen = new Set();

  for (const rec of rawRecords) {
    if (!rec || typeof rec !== "object") { dropped++; continue; }
    const ip = normalizeAndValidateGlobalIp(rec.ip);
    if (!ip || seen.has(ip)) { dropped++; continue; }
    const scenarios = Array.from(
      new Set((Array.isArray(rec.scenarios) ? rec.scenarios : []).map(String).filter((s) => ALLOWED_SCENARIOS.has(s)))
    ).sort();
    if (!scenarios.length) { dropped++; continue; }
    const scoreRaw = Number(rec.score ?? 0);
    const eventsRaw = Number(rec.events ?? 1);
    const score = Number.isFinite(scoreRaw) ? Math.max(0, Math.min(100000, Math.floor(scoreRaw))) : 0;
    const events = Number.isFinite(eventsRaw) ? Math.max(1, Math.min(1000000, Math.floor(eventsRaw))) : 1;
    const firstDay = DAY_RE.test(String(rec.first_day || "").slice(0, 10)) ? String(rec.first_day).slice(0, 10) : todayUtc;
    const lastDay = DAY_RE.test(String(rec.last_day || "").slice(0, 10)) ? String(rec.last_day).slice(0, 10) : todayUtc;

    seen.add(ip);
    accepted.push({ ip, scenarios, score, events, first_day: firstDay, last_day: lastDay });
  }
  return { accepted, dropped };
}

function loadLegacyTokenMap(env) {
  if (!env.NODE_TOKENS_JSON) return {};
  try {
    const parsed = JSON.parse(env.NODE_TOKENS_JSON);
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch (_) {
    return null;
  }
}

async function authenticateNode(nodeId, token, env) {
  // 1. Primary: Cloudflare KV (SHA-256 hash stored, never plaintext)
  if (env.NODES_KV) {
    const rec = await env.NODES_KV.get("node:" + nodeId, "json");
    if (rec) {
      if (rec.status !== "active") {
        return { ok: false, status: 403, error: "node credential has been revoked" };
      }
      const incomingHash = await sha256Hex(token);
      if (safeEqual(incomingHash, String(rec.token_hash || ""))) {
        return { ok: true, source: "kv", rec };
      }
      return { ok: false, status: 403, error: "unauthorized node_id or token" };
    }
  }

  // 2. Fallback: legacy NODE_TOKENS_JSON secret
  const tokenMap = loadLegacyTokenMap(env);
  if (tokenMap === null) {
    return { ok: false, status: 500, error: "gateway NODE_TOKENS_JSON misconfigured" };
  }
  const expected = tokenMap[nodeId];
  if (expected && safeEqual(token, String(expected))) {
    return { ok: true, source: "secret", rec: null };
  }
  return { ok: false, status: 403, error: "unauthorized node_id or token" };
}

async function checkRateLimit(nodeId, limitPerMin) {
  if (typeof caches === "undefined" || !caches.default) {
    return { allowed: true, remaining: limitPerMin };
  }
  const bucket = Math.floor(Date.now() / 60000);
  const key = new Request(`https://ratelimit.ssh-guard-cti.internal/${encodeURIComponent(nodeId)}/${bucket}`);
  const cache = caches.default;
  const hit = await cache.match(key);
  let count = hit ? Number(await hit.text()) || 0 : 0;
  if (count >= limitPerMin) return { allowed: false, remaining: 0 };
  const nextCount = count + 1;
  await cache.put(key, new Response(String(nextCount), { headers: { "Cache-Control": "max-age=65" } }));
  return { allowed: true, remaining: Math.max(0, limitPerMin - nextCount) };
}

export async function handleRequest(request, env, fetchImpl = fetch, ctx = null) {
  const url = new URL(request.url);
  const path = url.pathname;

  if (path === "/admin" || path.startsWith("/admin/")) {
    return handleAdminRoute(request, env, fetchImpl);
  }
  if (path.startsWith("/claim/")) {
    return handleClaimRoute(request, env, fetchImpl);
  }

  if (request.method === "GET" && (path === "/" || path === "/healthz")) {
    return jsonRes({
      ok: true,
      service: "ssh-guard-cti-gateway",
      version: "2.0",
      repo: env.GITHUB_REPO || "cyz-domo/ssh-guard-cti",
      portal: "https://cyz-domo.github.io/ssh-guard-cti/",
      endpoints: ["GET /healthz", "POST /v1/verify", "POST /v1/report", "GET /claim/<id>", "GET /admin"],
    });
  }

  if (request.method !== "POST" || (path !== "/v1/report" && path !== "/v1/verify")) {
    return jsonRes({ error: "not found" }, 404);
  }

  const ct = (request.headers.get("Content-Type") || "").split(";")[0].trim().toLowerCase();
  if (ct !== "application/json") {
    return jsonRes({ error: "Content-Type must be application/json" }, 415);
  }

  const authHdr = request.headers.get("Authorization") || "";
  const token = authHdr.startsWith("Bearer ") ? authHdr.slice(7).trim() : "";
  if (!token) return jsonRes({ error: "missing Bearer token" }, 401);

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

  const authRes = await authenticateNode(nodeId, token, env);
  if (!authRes.ok) {
    return jsonRes({ error: authRes.error }, authRes.status);
  }

  if (path === "/v1/verify") {
    return jsonRes({ ok: true, node_id: nodeId, auth_source: authRes.source, repo: env.GITHUB_REPO || "cyz-domo/ssh-guard-cti" }, 200);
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

  const ghToken = cleanGithubToken(env);
  const ghRepo = String(env.GITHUB_REPO || "").trim();
  if (!ghToken || !ghRepo) {
    return jsonRes({ error: "gateway missing GITHUB_TOKEN or GITHUB_REPO" }, 500);
  }
  if (/[\s=]/.test(ghToken)) {
    return jsonRes({ error: "GITHUB_TOKEN secret format invalid (contains whitespace or '=')" }, 500);
  }

  const dispatchRes = await fetchImpl(`https://api.github.com/repos/${ghRepo}/dispatches`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${ghToken}`,
      Accept: "application/vnd.github+json",
      "User-Agent": "ssh-guard-cti-gateway/2.0",
      "Content-Type": "application/json",
      "X-GitHub-Api-Version": "2022-11-28",
    },
    body: JSON.stringify({
      event_type: "ssh_guard_report",
      client_payload: { node_id: nodeId, records: accepted },
    }),
  });

  if (!dispatchRes.ok) {
    const detail = (await dispatchRes.text().catch(() => "")).slice(0, 300);
    return jsonRes({ error: "upstream dispatch failed", upstream_status: dispatchRes.status, detail }, 502);
  }

  // Update node usage metrics in KV asynchronously
  if (authRes.source === "kv" && authRes.rec && env.NODES_KV) {
    const rec = authRes.rec;
    rec.last_seen_at = Math.floor(Date.now() / 1000);
    rec.total_reports = (rec.total_reports || 0) + 1;
    rec.total_ips = (rec.total_ips || 0) + accepted.length;
    const putPromise = env.NODES_KV.put("node:" + nodeId, JSON.stringify(rec));
    if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(putPromise);
    else await putPromise;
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
  fetch(request, env, ctx) {
    return handleRequest(request, env, fetch, ctx);
  },
};
