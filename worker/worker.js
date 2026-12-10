/**
 * Optional Cloudflare Worker gateway for open community ssh-guard reporting.
 *
 * Accepts POST /v1/report from community nodes with per-node Bearer tokens,
 * validates & strips payload fields, applies basic size caps, and forwards to
 * GitHub repository_dispatch without exposing the GitHub PAT to contributors.
 *
 * Required Worker Secrets:
 *   GITHUB_TOKEN     - Fine-grained PAT with contents:write on the CTI repo
 *   NODE_TOKENS_JSON - JSON map of {"node-id": "secret-token", ...}
 *
 * Required Worker Vars (wrangler.toml):
 *   GITHUB_REPO      - e.g. "cyz-domo/ssh-guard-cti"
 */

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/healthz") {
      return Response.json({ ok: true, service: "ssh-guard-cti-gateway" });
    }
    if (request.method !== "POST" || url.pathname !== "/v1/report") {
      return Response.json({ error: "not found" }, { status: 404 });
    }

    const auth = request.headers.get("Authorization") || "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
    if (!token) {
      return Response.json({ error: "missing bearer token" }, { status: 401 });
    }

    let body;
    try {
      const text = await request.text();
      if (text.length > 60000) {
        return Response.json({ error: "payload too large (max 60KB)" }, { status: 413 });
      }
      body = JSON.parse(text);
    } catch (_) {
      return Response.json({ error: "invalid json" }, { status: 400 });
    }

    const nodeId = String(body.node_id || "").trim().toLowerCase();
    let tokenMap = {};
    try {
      tokenMap = JSON.parse(env.NODE_TOKENS_JSON || "{}");
    } catch (_) {
      return Response.json({ error: "gateway misconfigured" }, { status: 500 });
    }
    if (!nodeId || !tokenMap[nodeId] || tokenMap[nodeId] !== token) {
      return Response.json({ error: "unauthorized node" }, { status: 403 });
    }
    if (!Array.isArray(body.records) || body.records.length === 0 || body.records.length > 200) {
      return Response.json({ error: "records must contain 1..200 items" }, { status: 400 });
    }

    const dispatchRes = await fetch(`https://api.github.com/repos/${env.GITHUB_REPO}/dispatches`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.GITHUB_TOKEN}`,
        Accept: "application/vnd.github+json",
        "User-Agent": "ssh-guard-cti-gateway/1.0",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        event_type: "ssh_guard_report",
        client_payload: {
          node_id: nodeId,
          records: body.records,
        },
      }),
    });

    if (!dispatchRes.ok) {
      const detail = await dispatchRes.text().catch(() => "");
      return Response.json({ error: "upstream dispatch failed", status: dispatchRes.status, detail }, { status: 502 });
    }
    return Response.json({ accepted: true, node_id: nodeId, count: body.records.length }, { status: 202 });
  },
};
