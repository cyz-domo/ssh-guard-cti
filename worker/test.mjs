import assert from "node:assert/strict";
import test from "node:test";
import { handleRequest, normalizeAndValidateGlobalIp, safeEqual, sanitizeRecords } from "./worker.js";

const ENV = {
  GITHUB_REPO: "cyz-domo/ssh-guard-cti",
  GITHUB_TOKEN: "ghp_test_secret",
  NODE_TOKENS_JSON: JSON.stringify({ "community-01": "sgcti_valid_token_123" }),
  RATE_LIMIT_PER_MIN: "6",
};

test("safeEqual checks exact match", () => {
  assert.equal(safeEqual("abc", "abc"), true);
  assert.equal(safeEqual("abc", "abd"), false);
  assert.equal(safeEqual("abc", "ab"), false);
});

test("normalizeAndValidateGlobalIp filters private, docs, and public DNS", () => {
  assert.equal(normalizeAndValidateGlobalIp("45.148.10.22"), "45.148.10.22");
  assert.equal(normalizeAndValidateGlobalIp("[2606:4700::6810:85e5]"), "2606:4700::6810:85e5");
  assert.equal(normalizeAndValidateGlobalIp("10.10.1.9"), null);
  assert.equal(normalizeAndValidateGlobalIp("192.168.1.1"), null);
  assert.equal(normalizeAndValidateGlobalIp("127.0.0.1"), null);
  assert.equal(normalizeAndValidateGlobalIp("1.1.1.1"), null);
  assert.equal(normalizeAndValidateGlobalIp("8.8.8.8"), null);
  assert.equal(normalizeAndValidateGlobalIp("2001:db8::1"), null);
  assert.equal(normalizeAndValidateGlobalIp("fe80::1"), null);
  assert.equal(normalizeAndValidateGlobalIp("::1"), null);
});

test("sanitizeRecords strips unknown fields and drops invalid entries", () => {
  const { accepted, dropped } = sanitizeRecords(
    [
      { ip: "45.148.10.22", scenarios: ["ssh-brute-force", "evil-injected"], score: 120, events: 30, hostname: "leak" },
      { ip: "10.0.0.5", scenarios: ["ssh-brute-force"], score: 999 },
      { ip: "8.8.8.8", scenarios: ["ssh-brute-force"], score: 999 },
      { ip: "45.148.10.22", scenarios: ["ssh-repeat-offender"], score: 200 }, // duplicate
    ],
    "2026-12-11"
  );
  assert.equal(accepted.length, 1);
  assert.equal(dropped, 3);
  assert.deepEqual(accepted[0], {
    ip: "45.148.10.22",
    scenarios: ["ssh-brute-force"],
    score: 120,
    events: 30,
    first_day: "2026-12-11",
    last_day: "2026-12-11",
  });
});

test("GET /healthz returns ok without secrets", async () => {
  const res = await handleRequest(new Request("https://gw.example/healthz"), ENV);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.ok, true);
  assert.equal(JSON.stringify(body).includes("sgcti_valid"), false);
});

test("POST /v1/verify validates node token", async () => {
  const bad = await handleRequest(
    new Request("https://gw.example/v1/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer wrong" },
      body: JSON.stringify({ node_id: "community-01" }),
    }),
    ENV
  );
  assert.equal(bad.status, 403);

  const ok = await handleRequest(
    new Request("https://gw.example/v1/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer sgcti_valid_token_123" },
      body: JSON.stringify({ node_id: "community-01" }),
    }),
    ENV
  );
  assert.equal(ok.status, 200);
});

test("POST /v1/report forwards sanitized payload to GitHub dispatch", async () => {
  let captured = null;
  const mockFetch = async (url, opts) => {
    captured = { url, opts, body: JSON.parse(opts.body) };
    return new Response(null, { status: 204 });
  };

  const res = await handleRequest(
    new Request("https://gw.example/v1/report", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer sgcti_valid_token_123" },
      body: JSON.stringify({
        node_id: "community-01",
        records: [
          { ip: "193.47.62.152", scenarios: ["ssh-repeat-offender"], score: 500, events: 160, first_day: "2026-12-01", last_day: "2026-12-10" },
          { ip: "1.1.1.1", scenarios: ["ssh-brute-force"], score: 50 },
        ],
      }),
    }),
    ENV,
    mockFetch
  );

  assert.equal(res.status, 202);
  const data = await res.json();
  assert.equal(data.count, 1);
  assert.equal(data.dropped, 1);
  assert.equal(captured.url, "https://api.github.com/repos/cyz-domo/ssh-guard-cti/dispatches");
  assert.equal(captured.body.event_type, "ssh_guard_report");
  assert.equal(captured.body.client_payload.records.length, 1);
});
