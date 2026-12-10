#!/usr/bin/env node
import crypto from "node:crypto";

const nodeId = (process.argv[2] || "community-01").trim().toLowerCase();
const gatewayUrl = (process.argv[3] || "https://ssh-guard-cti-gateway.<your-subdomain>.workers.dev/v1/report").trim();

if (!/^[a-z0-9][a-z0-9_-]{1,31}$/.test(nodeId)) {
  console.error("Invalid node_id. Use lowercase letters, digits, '-' or '_' (2..32 chars).");
  process.exit(1);
}

const token = "sgcti_" + crypto.randomBytes(24).toString("base64url");

console.log("=== 1) Add to Cloudflare Worker Secret NODE_TOKENS_JSON (single-line) ===");
console.log(JSON.stringify({ [nodeId]: token }));
console.log("");
console.log("=== 2) Give this config to the community node (/etc/ssh-guard/report.env) ===");
console.log(`SSH_GUARD_NODE_ID=${nodeId}`);
console.log(`SSH_GUARD_CTI_ENDPOINT=${gatewayUrl}`);
console.log(`SSH_GUARD_CTI_ENDPOINT_TOKEN=${token}`);
