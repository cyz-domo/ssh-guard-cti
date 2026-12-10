# SSH Guard CTI Cloudflare Worker Gateway

Open community reporting gateway that lets external `ssh-guard` nodes submit sanitized SSH attack signals **without ever sharing your GitHub PAT**.

## Security Guarantees

- Your `GITHUB_TOKEN` stays encrypted inside Cloudflare Worker Secrets.
- Each community contributor receives a unique, revocable Bearer token (`NODE_TOKENS_JSON`).
- Edge-level rate limiting (default `6 batches / min / node`), constant-time token verification, strict IPv4/IPv6 global-only validation, never-list filtering, and field stripping before forwarding to GitHub `repository_dispatch`.

## One-Click Deploy

### Windows (PowerShell)
```powershell
cd worker
.\deploy.ps1
```

### Linux / macOS
```bash
cd worker
./deploy.sh
```

## Configure Secrets (First-Time Setup)

1. Store your `cyz-domo/ssh-guard-cti` Fine-grained PAT (`Contents: Read and write`):
   ```bash
   npx wrangler secret put GITHUB_TOKEN
   ```
2. Generate one or more community node tokens:
   ```bash
   npm run gen-token -- community-01 https://ssh-guard-cti-gateway.<your-subdomain>.workers.dev/v1/report
   ```
3. Store the JSON token map (add/remove keys anytime to issue or revoke node access):
   ```bash
   npx wrangler secret put NODE_TOKENS_JSON
   # Paste e.g.: {"community-01":"sgcti_...","community-02":"sgcti_..."}
   ```

## Verify Gateway

```bash
# 1. Health check
curl -fsS https://ssh-guard-cti-gateway.<your-subdomain>.workers.dev/healthz

# 2. Verify a community node token (does NOT trigger GitHub Actions)
curl -fsS -X POST \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer sgcti_..." \
  -d '{"node_id":"community-01"}' \
  https://ssh-guard-cti-gateway.<your-subdomain>.workers.dev/v1/verify
```
