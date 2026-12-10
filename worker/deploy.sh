#!/usr/bin/env bash
# One-click deploy script for Linux / macOS
set -euo pipefail
cd "$(dirname "$0")"

echo "1/4 Installing dependencies & running unit tests..."
[[ -d node_modules ]] || npm install
npm test

echo "2/4 Checking Cloudflare login..."
if ! npx wrangler whoami >/dev/null 2>&1; then
  npx wrangler login
fi

echo "3/4 Deploying Worker to Cloudflare..."
npx wrangler deploy

echo ""
echo "4/4 First-time setup: configure your 2 encrypted Secrets:"
echo "  npx wrangler secret put GITHUB_TOKEN"
echo "  npx wrangler secret put NODE_TOKENS_JSON"
echo ""
echo "Generate a new community node token:"
echo "  npm run gen-token -- community-01 https://ssh-guard-cti-gateway.<your-subdomain>.workers.dev/v1/report"
