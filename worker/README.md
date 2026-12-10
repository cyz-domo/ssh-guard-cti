# SSH Guard CTI Cloudflare Worker Gateway & Zero Trust Admin Console

Custom domain: **`https://ssh-guard.6143443.xyz`**

## Routes

| Route | Auth | Purpose |
|---|---|---|
| `GET /healthz` | Public | Health check |
| `POST /v1/verify` | Node Bearer Token | Verify community node credential |
| `POST /v1/report` | Node Bearer Token | Submit sanitized attack summaries → GitHub `repository_dispatch` |
| `GET /claim/<id>` | GitHub OAuth (applicant only) | One-time, burn-after-reading credential claim page (24h TTL, AES-256-GCM encrypted at rest in KV) |
| `GET /admin` & `/admin/api/*` | Cloudflare Zero Trust Access (RS256 JWT verified) | Approve/reject onboarding Issues, inspect/rotate/revoke KV node credentials, view audit log |

## Setup Guide (Zero Trust + GitHub OAuth)

### 1. Create a GitHub OAuth App (for `/claim/*`)
1. Open https://github.com/settings/developers → **OAuth Apps** → **New OAuth App**.
2. Fill in:
   - **Application name**: `SSH Guard CTI Node Claim`
   - **Homepage URL**: `https://cyz-domo.github.io/ssh-guard-cti/`
   - **Authorization callback URL**: `https://ssh-guard.6143443.xyz/claim/callback`
3. Copy **Client ID** and generate a **Client Secret**, then store them in Cloudflare Worker Secrets:
   ```powershell
   npx wrangler secret put GITHUB_OAUTH_CLIENT_ID
   npx wrangler secret put GITHUB_OAUTH_CLIENT_SECRET
   ```
4. Ensure your `GITHUB_TOKEN` Fine-grained PAT on `cyz-domo/ssh-guard-cti` has both:
   - **Contents**: Read and write (for `repository_dispatch`)
   - **Issues**: Read and write (for reading `node-onboarding` Issues, posting claim links, and closing approved Issues)

### 2. Protect `/admin` with Cloudflare Zero Trust Access
1. Open Cloudflare Zero Trust Dashboard → **Access → Applications → Add an application → Self-hosted**.
2. Application configuration:
   - **Application name**: `SSH Guard CTI Admin`
   - **Application domain**: `ssh-guard.6143443.xyz`, **Path**: `admin` (covers `/admin` and `/admin/*`; leaves `/v1/*` and `/claim/*` open!)
3. Add an **Allow** policy restricted to **your own email** (e.g. `2926930231@qq.com` or GitHub OAuth).
4. Save and copy:
   - **Application Audience (AUD) Tag**
   - Your team domain (`<your-team>.cloudflareaccess.com`, shown in Zero Trust → Settings → Custom Pages / Team domain)
5. Store them as Worker Secrets:
   ```powershell
   npx wrangler secret put CF_ACCESS_TEAM_DOMAIN
   npx wrangler secret put CF_ACCESS_AUD
   npx wrangler secret put ADMIN_EMAILS
   ```

### 3. Deploy
```powershell
cd E:\learn\ssh-guard-cti\worker
npm test
npx wrangler deploy
```

Then open **`https://ssh-guard.6143443.xyz/admin`**!
