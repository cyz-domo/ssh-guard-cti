# One-click deploy script for Windows PowerShell
# Usage:
#   cd E:\learn\ssh-guard-cti\worker
#   .\deploy.ps1
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Write-Host "1/4 Installing wrangler & running unit tests..." -ForegroundColor Cyan
if (-not (Test-Path node_modules)) {
  npm install
}
npm test

Write-Host "2/4 Checking Cloudflare login..." -ForegroundColor Cyan
$whoami = npx wrangler whoami 2>&1
if ($LASTEXITCODE -ne 0) {
  Write-Host "Not logged in yet. Opening Cloudflare OAuth login..." -ForegroundColor Yellow
  npx wrangler login
} else {
  Write-Host $whoami
}

Write-Host "3/4 Deploying Worker to Cloudflare..." -ForegroundColor Cyan
npx wrangler deploy

Write-Host ""
Write-Host "4/4 Next step (first-time setup only): configure your 2 encrypted Secrets:" -ForegroundColor Green
Write-Host "  npx wrangler secret put GITHUB_TOKEN"
Write-Host "  npx wrangler secret put NODE_TOKENS_JSON"
Write-Host ""
Write-Host "Tip: Generate a community node token with:" -ForegroundColor Cyan
Write-Host "  npm run gen-token -- community-01 https://ssh-guard-cti-gateway.<your-subdomain>.workers.dev/v1/report"
