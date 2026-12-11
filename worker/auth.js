/**
 * Cryptographic helpers, KV audit logger, and Cloudflare Access RS256 JWT verification.
 */

const JWKS_CACHE = new Map();
const JWKS_TTL_MS = 10 * 60 * 1000;

export function jsonRes(obj, status = 200, extraHeaders = {}) {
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

export function escHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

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

function bytesToBase64Url(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlToBytes(str) {
  const pad = str.length % 4 === 0 ? "" : "=".repeat(4 - (str.length % 4));
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/") + pad;
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function randomId(numBytes = 24) {
  const buf = new Uint8Array(numBytes);
  crypto.getRandomValues(buf);
  return bytesToBase64Url(buf);
}

export function generateNodeToken() {
  return "sgcti_" + randomId(24);
}

export async function sha256Hex(str) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function deriveAesKey(secretMaterial) {
  const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("ssh-guard-cti-claim:" + secretMaterial));
  return crypto.subtle.importKey("raw", hash, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

export function getEncryptionSecret(env) {
  return (
    String(env.CLAIM_ENCRYPTION_KEY || "").trim() ||
    String(env.GITHUB_OAUTH_CLIENT_SECRET || "").trim() ||
    String(env.GITHUB_TOKEN || "").trim()
  );
}

export async function encryptText(plain, secretMaterial) {
  const key = await deriveAesKey(secretMaterial);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(plain));
  return "v1:" + bytesToBase64Url(iv) + ":" + bytesToBase64Url(new Uint8Array(ct));
}

export async function decryptText(blob, secretMaterial) {
  const parts = String(blob || "").split(":");
  if (parts.length !== 3 || parts[0] !== "v1") {
    throw new Error("invalid encrypted claim payload");
  }
  const key = await deriveAesKey(secretMaterial);
  const iv = base64UrlToBytes(parts[1]);
  const ct = base64UrlToBytes(parts[2]);
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct);
  return new TextDecoder().decode(pt);
}

export function cleanGithubToken(env) {
  return String(env.GITHUB_TOKEN || "")
    .trim()
    .replace(/^Bearer\s+/i, "")
    .replace(/^["']|["']$/g, "");
}

export function parseCookie(request, name) {
  const raw = request.headers.get("Cookie") || "";
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    if (part.slice(0, idx).trim() === name) {
      return decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return "";
}

async function fetchJwks(teamDomain, fetchImpl, forceRefresh = false) {
  const now = Date.now();
  const cached = JWKS_CACHE.get(teamDomain);
  if (!forceRefresh && cached && cached.expiresAt > now) {
    return cached.keys;
  }
  const url = `https://${teamDomain}/cdn-cgi/access/certs`;
  const res = await fetchImpl(url, { headers: { Accept: "application/json" } });
  if (!res.ok) {
    throw new Error(`failed to fetch Access certs (HTTP ${res.status})`);
  }
  const data = await res.json();
  const keys = Array.isArray(data.keys) ? data.keys : [];
  JWKS_CACHE.set(teamDomain, { keys, expiresAt: now + JWKS_TTL_MS });
  return keys;
}

/**
 * Verify Cloudflare Zero Trust Access authentication.
 * - Strict mode (when CF_ACCESS_TEAM_DOMAIN & CF_ACCESS_AUD are set): full RS256 JWKS verification.
 * - Edge-trust mode (when unset, with workers_dev = false): trusts Cloudflare Access edge-injected
 *   Cf-Access-Jwt-Assertion + Cf-Access-Authenticated-User-Email headers (stripped by CF edge if forged).
 */
export async function verifyCfAccessJwt(request, env, fetchImpl = fetch) {
  const teamDomain = String(env.CF_ACCESS_TEAM_DOMAIN || "")
    .trim()
    .replace(/^https?:\/\//i, "")
    .replace(/\/.*$/, "");
  const expectedAud = String(env.CF_ACCESS_AUD || "").trim();

  const jwt = (request.headers.get("Cf-Access-Jwt-Assertion") || parseCookie(request, "CF_Authorization") || "").trim();
  const edgeEmail = (request.headers.get("Cf-Access-Authenticated-User-Email") || "").trim().toLowerCase();

  if (!jwt) {
    return { ok: false, status: 401, error: "缺少 Cloudflare Access 认证凭证（请确认已在 Zero Trust 中保护 /admin 路径）" };
  }

  const segments = jwt.split(".");
  if (segments.length !== 3) {
    return { ok: false, status: 401, error: "无效的 Access JWT 格式" };
  }

  let header, payload;
  try {
    header = JSON.parse(new TextDecoder().decode(base64UrlToBytes(segments[0])));
    payload = JSON.parse(new TextDecoder().decode(base64UrlToBytes(segments[1])));
  } catch (_) {
    return { ok: false, status: 401, error: "无法解析 Access JWT" };
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== "number" || payload.exp <= nowSec) {
    return { ok: false, status: 401, error: "Access 会话已过期，请刷新重新登录" };
  }
  if (typeof payload.nbf === "number" && payload.nbf > nowSec + 30) {
    return { ok: false, status: 401, error: "Access JWT 尚未生效" };
  }

  // Edge-trust mode when CF_ACCESS_TEAM_DOMAIN / CF_ACCESS_AUD are not configured
  if (!teamDomain || !expectedAud) {
    if (!edgeEmail) {
      return { ok: false, status: 401, error: "缺少 Cloudflare Access 边缘身份头（请通过已配置 Zero Trust 的自定义域名访问）" };
    }
    const allowRaw = String(env.ADMIN_EMAILS || "").trim();
    if (allowRaw) {
      const allowed = allowRaw.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
      if (!allowed.includes(edgeEmail)) {
        return { ok: false, status: 403, error: `账号 ${edgeEmail} 不在 ADMIN_EMAILS 白名单中` };
      }
    }
    return { ok: true, email: edgeEmail, sub: String(payload.sub || ""), mode: "edge" };
  }

  if (header.alg !== "RS256" || !header.kid) {
    return { ok: false, status: 401, error: "不支持的 JWT 签名算法" };
  }

  const audList = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!audList.includes(expectedAud)) {
    return { ok: false, status: 403, error: "Access JWT Audience 不匹配" };
  }

  let keys;
  try {
    keys = await fetchJwks(teamDomain, fetchImpl, false);
  } catch (err) {
    return { ok: false, status: 502, error: err.message };
  }
  let jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk) {
    try {
      keys = await fetchJwks(teamDomain, fetchImpl, true);
      jwk = keys.find((k) => k.kid === header.kid);
    } catch (err) {
      return { ok: false, status: 502, error: err.message };
    }
  }
  if (!jwk) {
    return { ok: false, status: 401, error: "找不到匹配的 Access 公钥 (kid)" };
  }

  let valid = false;
  try {
    const key = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"]
    );
    const sig = base64UrlToBytes(segments[2]);
    const signingInput = new TextEncoder().encode(segments[0] + "." + segments[1]);
    valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, sig, signingInput);
  } catch (_) {
    valid = false;
  }

  if (!valid) {
    return { ok: false, status: 401, error: "Access JWT 签名校验失败" };
  }

  const email = String(payload.email || "").trim().toLowerCase();
  const allowRaw = String(env.ADMIN_EMAILS || "").trim();
  if (allowRaw) {
    const allowed = allowRaw
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    if (!email || !allowed.includes(email)) {
      return { ok: false, status: 403, error: `账号 ${email || "unknown"} 不在 ADMIN_EMAILS 白名单中` };
    }
  }

  return { ok: true, email: email || String(payload.sub || "admin"), sub: String(payload.sub || "") };
}

export async function appendAudit(env, entry) {
  if (!env.NODES_KV) return;
  try {
    const existing = (await env.NODES_KV.get("audit:recent", "json")) || [];
    const list = Array.isArray(existing) ? existing : [];
    list.unshift({
      at: Math.floor(Date.now() / 1000),
      ...entry,
    });
    await env.NODES_KV.put("audit:recent", JSON.stringify(list.slice(0, 100)));
  } catch (_) {}
}
