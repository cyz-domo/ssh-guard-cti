import assert from "node:assert/strict";
import test from "node:test";
import { parseOnboardingIssue } from "./admin.js";
import { decryptText, encryptText, sha256Hex } from "./auth.js";
import { handleRequest, normalizeAndValidateGlobalIp, safeEqual, sanitizeRecords } from "./worker.js";

function createMemoryKV() {
  const store = new Map();
  return {
    async get(k, type) {
      const v = store.get(k);
      if (v === undefined) return null;
      return type === "json" ? JSON.parse(v) : v;
    },
    async put(k, v) {
      store.set(k, String(v));
    },
    async delete(k) {
      store.delete(k);
    },
    async list({ prefix = "" } = {}) {
      const keys = [...store.keys()].filter((k) => k.startsWith(prefix)).map((name) => ({ name }));
      return { keys, list_complete: true };
    },
  };
}

const ENV = {
  GITHUB_REPO: "cyz-domo/ssh-guard-cti",
  GITHUB_TOKEN: "ghp_test_secret",
  NODE_TOKENS_JSON: JSON.stringify({ "community-01": "sgcti_valid_token_123" }),
  RATE_LIMIT_PER_MIN: "6",
};

test("safeEqual & AES-GCM encryption round-trip", async () => {
  assert.equal(safeEqual("abc", "abc"), true);
  assert.equal(safeEqual("abc", "abd"), false);
  const enc = await encryptText("sgcti_secret_token_999", "master-key-xyz");
  assert.ok(enc.startsWith("v1:"));
  assert.equal(enc.includes("sgcti_secret"), false);
  assert.equal(await decryptText(enc, "master-key-xyz"), "sgcti_secret_token_999");
});

test("normalizeAndValidateGlobalIp filters private, docs, and public DNS", () => {
  assert.equal(normalizeAndValidateGlobalIp("45.148.10.22"), "45.148.10.22");
  assert.equal(normalizeAndValidateGlobalIp("[2606:4700::6810:85e5]"), "2606:4700::6810:85e5");
  assert.equal(normalizeAndValidateGlobalIp("10.10.1.9"), null);
  assert.equal(normalizeAndValidateGlobalIp("1.1.1.1"), null);
  assert.equal(normalizeAndValidateGlobalIp("8.8.8.8"), null);
  assert.equal(normalizeAndValidateGlobalIp("2001:db8::1"), null);
  assert.equal(normalizeAndValidateGlobalIp("::1"), null);
});

test("sanitizeRecords strips unknown fields and drops invalid entries", () => {
  const { accepted, dropped } = sanitizeRecords(
    [
      { ip: "45.148.10.22", scenarios: ["ssh-brute-force", "evil"], score: 120, events: 30, hostname: "leak" },
      { ip: "10.0.0.5", scenarios: ["ssh-brute-force"], score: 999 },
      { ip: "8.8.8.8", scenarios: ["ssh-brute-force"], score: 999 },
    ],
    "2026-12-11"
  );
  assert.equal(accepted.length, 1);
  assert.equal(dropped, 2);
  assert.equal(accepted[0].hostname, undefined);
});

test("KV-backed node authentication enforces active status & updates counters", async () => {
  const kv = createMemoryKV();
  const tok = "sgcti_kv_node_token_abc";
  await kv.put(
    "node:community-kv",
    JSON.stringify({
      node_id: "community-kv",
      token_hash: await sha256Hex(tok),
      status: "active",
      total_reports: 0,
      total_ips: 0,
    })
  );
  const env = { ...ENV, NODES_KV: kv };
  const mockFetch = async () => new Response(null, { status: 204 });

  const ok = await handleRequest(
    new Request("https://ssh-guard.6143443.xyz/v1/report", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer " + tok },
      body: JSON.stringify({ node_id: "community-kv", records: [{ ip: "193.47.62.152", scenarios: ["ssh-brute-force"], score: 50 }] }),
    }),
    env,
    mockFetch
  );
  assert.equal(ok.status, 202);
  const updated = await kv.get("node:community-kv", "json");
  assert.equal(updated.total_reports, 1);
  assert.equal(updated.total_ips, 1);

  // Revoke and verify immediate 403
  updated.status = "revoked";
  await kv.put("node:community-kv", JSON.stringify(updated));
  const blocked = await handleRequest(
    new Request("https://ssh-guard.6143443.xyz/v1/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer " + tok },
      body: JSON.stringify({ node_id: "community-kv" }),
    }),
    env
  );
  assert.equal(blocked.status, 403);
});

test("/admin blocks missing JWT and accepts CF Access edge headers when AUD unset", async () => {
  const r401 = await handleRequest(new Request("https://ssh-guard.6143443.xyz/admin/api/overview"), ENV);
  assert.equal(r401.status, 401);

  const b64u = (obj) => Buffer.from(JSON.stringify(obj)).toString("base64url");
  const fakeJwt = `${b64u({ alg: "RS256", kid: "k1" })}.${b64u({ exp: Math.floor(Date.now() / 1000) + 300, email: "admin@example.com" })}.sig`;
  const kv = createMemoryKV();
  const mockGh = async () => new Response(JSON.stringify([]), { status: 200 });
  const okRes = await handleRequest(
    new Request("https://ssh-guard.6143443.xyz/admin/api/overview", {
      headers: {
        "Cf-Access-Jwt-Assertion": fakeJwt,
        "Cf-Access-Authenticated-User-Email": "admin@example.com",
      },
    }),
    { ...ENV, NODES_KV: kv },
    mockGh
  );
  assert.equal(okRes.status, 200);
  const ov = await okRes.json();
  assert.equal(ov.admin_email, "admin@example.com");
});

test("/claim GitHub OAuth enforces user match and burns claim after reading", async () => {
  const kv = createMemoryKV();
  const env = {
    ...ENV,
    NODES_KV: kv,
    GITHUB_OAUTH_CLIENT_ID: "cid_123",
    GITHUB_OAUTH_CLIENT_SECRET: "csec_456",
  };
  const claimId = "abcdefghijklmnop123456";
  const enc = await encryptText("sgcti_once_only_token", "csec_456");
  await kv.put(
    "claim:" + claimId,
    JSON.stringify({
      claim_id: claimId,
      node_id: "community-alice",
      allowed_github_user: "alice",
      token_enc: enc,
      gateway_url: "https://ssh-guard.6143443.xyz/v1/report",
      expires_at: Math.floor(Date.now() / 1000) + 3600,
    })
  );

  // 1. Start OAuth
  const startRes = await handleRequest(new Request(`https://ssh-guard.6143443.xyz/claim/${claimId}/start`), env);
  assert.equal(startRes.status, 302);
  const loc = new URL(startRes.headers.get("Location"));
  const state1 = loc.searchParams.get("state");

  // 2. Wrong GitHub user (@bob) -> 403, claim NOT burned
  const mockBobFetch = async (u) => {
    if (String(u).includes("oauth/access_token")) return new Response(JSON.stringify({ access_token: "gho_bob" }), { status: 200 });
    return new Response(JSON.stringify({ login: "bob" }), { status: 200 });
  };
  const bobRes = await handleRequest(
    new Request(`https://ssh-guard.6143443.xyz/claim/callback?code=c1&state=${state1}`, {
      headers: { Cookie: `sg_oauth_state=${state1}` },
    }),
    env,
    mockBobFetch
  );
  assert.equal(bobRes.status, 403);
  assert.ok(await kv.get("claim:" + claimId, "json")); // still intact!

  // 3. Right GitHub user (@alice) -> 200 with plaintext token, claim BURNED
  const start2 = await handleRequest(new Request(`https://ssh-guard.6143443.xyz/claim/${claimId}/start`), env);
  const state2 = new URL(start2.headers.get("Location")).searchParams.get("state");
  const mockAliceFetch = async (u) => {
    if (String(u).includes("oauth/access_token")) return new Response(JSON.stringify({ access_token: "gho_alice" }), { status: 200 });
    return new Response(JSON.stringify({ login: "Alice" }), { status: 200 });
  };
  const aliceRes = await handleRequest(
    new Request(`https://ssh-guard.6143443.xyz/claim/callback?code=c2&state=${state2}`, {
      headers: { Cookie: `sg_oauth_state=${state2}` },
    }),
    env,
    mockAliceFetch
  );
  assert.equal(aliceRes.status, 200);
  const html = await aliceRes.text();
  assert.ok(html.includes("sgcti_once_only_token"));
  assert.equal(await kv.get("claim:" + claimId), null); // burned!
});

test("parseOnboardingIssue parses GitHub Issue Form markdown", () => {
  const parsed = parseOnboardingIssue({
    number: 7,
    title: "[Node] community-hk",
    html_url: "https://github.com/cyz-domo/ssh-guard-cti/issues/7",
    user: { login: "alice" },
    created_at: "2026-12-11T00:00:00Z",
    body: "### 期望匿名节点 ID / Desired Node ID\n\ncommunity-hk\n\n### 所在大区 / Approximate Region\n\nAsia-Pacific\n",
  });
  assert.equal(parsed.desired_node_id, "community-hk");
  assert.equal(parsed.region, "Asia-Pacific");
  assert.equal(parsed.author, "alice");
});
