/**
 * GitHub OAuth identity-bound, one-time burn-after-reading credential claim flow (/claim/*).
 */

import { appendAudit, decryptText, escHtml, getEncryptionSecret, parseCookie, randomId } from "./auth.js";

function htmlPage(title, bodyHtml, status = 200, extraHeaders = {}) {
  const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escHtml(title)} · SSH Guard CTI</title>
<style>
  :root { --bg:#080c14; --sf:#0f1624; --sf2:#0b111d; --bd:#1e2c44; --tx:#eaf1fb; --mu:#8496b2; --ac:#38bdf8; --gn:#34d399; --rd:#f87171; --am:#fbbf24; }
  * { box-sizing: border-box; }
  body { margin:0; min-height:100vh; display:grid; place-items:center; padding:24px; background:radial-gradient(900px 420px at 20% 0%, rgba(56,189,248,.10), transparent 60%), var(--bg); color:var(--tx); font:14px/1.6 system-ui,-apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif; }
  .card { width:min(620px, 100%); background:var(--sf); border:1px solid var(--bd); border-radius:14px; padding:26px 28px; box-shadow:0 24px 60px rgba(0,0,0,.45); }
  h1 { margin:0 0 8px; font-size:20px; }
  .sub { color:var(--mu); margin:0 0 18px; font-size:13px; }
  .box { background:var(--sf2); border:1px solid var(--bd); border-radius:10px; padding:13px 15px; margin:12px 0; }
  .warn { border-left:3px solid var(--am); color:#fde68a; background:rgba(251,191,36,.08); padding:10px 13px; border-radius:0 9px 9px 0; font-size:12.5px; margin:14px 0; }
  .err { border-left:3px solid var(--rd); color:#fecaca; background:rgba(248,113,113,.09); padding:10px 13px; border-radius:0 9px 9px 0; font-size:13px; margin:14px 0; }
  .ok { border-left:3px solid var(--gn); color:#a7f3d0; background:rgba(52,211,153,.09); padding:10px 13px; border-radius:0 9px 9px 0; font-size:13px; margin:14px 0; }
  pre { margin:0; overflow:auto; font-family:ui-monospace,Consolas,monospace; font-size:12.5px; line-height:1.55; color:#dbeafe; white-space:pre-wrap; word-break:break-all; }
  .btn { display:inline-flex; align-items:center; gap:8px; padding:10px 18px; border-radius:9px; border:1px solid rgba(56,189,248,.45); background:rgba(56,189,248,.14); color:#bae6fd; font-weight:600; text-decoration:none; cursor:pointer; font-size:13.5px; }
  .btn:hover { background:rgba(56,189,248,.24); }
  .kv { display:grid; grid-template-columns:100px 1fr; gap:6px 10px; font-size:13px; }
  .kv .k { color:var(--mu); }
  code { font-family:ui-monospace,Consolas,monospace; }
</style>
</head>
<body>
  <main class="card">${bodyHtml}</main>
</body>
</html>`;
  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store, no-cache, must-revalidate",
      "X-Frame-Options": "DENY",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'",
      ...extraHeaders,
    },
  });
}

export async function handleClaimRoute(request, env, fetchImpl = fetch) {
  const url = new URL(request.url);
  const path = url.pathname;

  if (!env.NODES_KV) {
    return htmlPage("服务未就绪", `<h1>服务未就绪</h1><div class="err">Worker 尚未绑定 NODES_KV 命名空间。</div>`, 503);
  }

  // OAuth callback: /claim/callback?code=...&state=...
  if (path === "/claim/callback" && request.method === "GET") {
    return handleOAuthCallback(request, env, fetchImpl);
  }

  // Start GitHub OAuth: /claim/<claimId>/start
  const startMatch = path.match(/^\/claim\/([A-Za-z0-9_-]{16,80})\/start$/);
  if (startMatch && request.method === "GET") {
    const claimId = startMatch[1];
    const clientId = String(env.GITHUB_OAUTH_CLIENT_ID || "").trim();
    if (!clientId || !String(env.GITHUB_OAUTH_CLIENT_SECRET || "").trim()) {
      return htmlPage("OAuth 未配置", `<h1>GitHub OAuth 未配置</h1><div class="err">管理员尚未设置 GITHUB_OAUTH_CLIENT_ID / GITHUB_OAUTH_CLIENT_SECRET。</div>`, 503);
    }
    const claim = await env.NODES_KV.get("claim:" + claimId, "json");
    if (!claim) {
      return htmlPage("凭证已失效", `<h1>链接无效或已被领取</h1><div class="err">该一次性领取链接不存在、已超过 24 小时有效期，或已经被领取销毁。</div>`, 404);
    }

    const oauthState = randomId(24);
    await env.NODES_KV.put("oauth_state:" + oauthState, JSON.stringify({ claim_id: claimId }), { expirationTtl: 600 });

    const redirectUri = `${url.origin}/claim/callback`;
    const ghUrl = new URL("https://github.com/login/oauth/authorize");
    ghUrl.searchParams.set("client_id", clientId);
    ghUrl.searchParams.set("redirect_uri", redirectUri);
    ghUrl.searchParams.set("scope", "read:user");
    ghUrl.searchParams.set("state", oauthState);

    return new Response(null, {
      status: 302,
      headers: {
        Location: ghUrl.toString(),
        "Cache-Control": "no-store",
        "Set-Cookie": `sg_oauth_state=${oauthState}; Path=/claim/callback; HttpOnly; Secure; SameSite=Lax; Max-Age=600`,
      },
    });
  }

  // Claim landing page: /claim/<claimId>
  const landingMatch = path.match(/^\/claim\/([A-Za-z0-9_-]{16,80})$/);
  if (landingMatch && request.method === "GET") {
    const claimId = landingMatch[1];
    const claim = await env.NODES_KV.get("claim:" + claimId, "json");
    if (!claim) {
      return htmlPage(
        "凭证不可用",
        `<h1>一次性凭证链接已失效</h1>
         <p class="sub">SSH Guard CTI 社区节点凭证领取</p>
         <div class="err">该链接不存在、已过期（24 小时），或已被领取并自动销毁。如需重新签发，请在原 GitHub Issue 下留言联系管理员轮换。</div>`,
        404
      );
    }
    const expStr = new Date((claim.expires_at || 0) * 1000).toISOString().replace("T", " ").slice(0, 19) + " UTC";
    return htmlPage(
      "领取节点凭证",
      `<h1>领取社区节点上报凭证</h1>
       <p class="sub">此凭证强绑定申请人 GitHub 身份，展示一次后立即从服务器销毁。</p>
       <div class="box kv">
         <div class="k">节点 ID</div><div><code>${escHtml(claim.node_id)}</code></div>
         <div class="k">绑定账号</div><div><code>@${escHtml(claim.allowed_github_user)}</code></div>
         <div class="k">链接有效期</div><div>${escHtml(expStr)}</div>
       </div>
       <div class="warn">请确保准备妥善保存配置后再点击领取——登录后页面仅展示一次明文 Token，刷新或关闭页面后无法再次查看。</div>
       <p><a class="btn" href="/claim/${escHtml(claimId)}/start">使用 GitHub 账号 @${escHtml(claim.allowed_github_user)} 登录并领取</a></p>`
    );
  }

  return htmlPage("未找到页面", `<h1>404 Not Found</h1>`, 404);
}

async function handleOAuthCallback(request, env, fetchImpl) {
  const url = new URL(request.url);
  const code = (url.searchParams.get("code") || "").trim();
  const stateParam = (url.searchParams.get("state") || "").trim();
  const cookieState = parseCookie(request, "sg_oauth_state");

  const clearCookie = "sg_oauth_state=; Path=/claim/callback; HttpOnly; Secure; SameSite=Lax; Max-Age=0";

  if (!code || !stateParam || !cookieState || stateParam !== cookieState) {
    return htmlPage("校验失败", `<h1>OAuth 状态校验失败</h1><div class="err">检测到无效或过期的登录会话（CSRF 保护），请重新打开原领取链接重试。</div>`, 400, { "Set-Cookie": clearCookie });
  }

  const stateData = await env.NODES_KV.get("oauth_state:" + stateParam, "json");
  await env.NODES_KV.delete("oauth_state:" + stateParam);
  if (!stateData || !stateData.claim_id) {
    return htmlPage("会话已过期", `<h1>OAuth 会话已过期</h1><div class="err">请返回原领取链接重新登录。</div>`, 400, { "Set-Cookie": clearCookie });
  }

  const claimKey = "claim:" + stateData.claim_id;
  const claim = await env.NODES_KV.get(claimKey, "json");
  if (!claim) {
    return htmlPage("凭证已销毁", `<h1>凭证已被领取或已过期</h1><div class="err">该一次性领取凭证已不存在。</div>`, 410, { "Set-Cookie": clearCookie });
  }

  // Exchange code for access token
  const tokenRes = await fetchImpl("https://github.com/login/oauth/access_token", {
    method: "POST",
    headers: { Accept: "application/json", "Content-Type": "application/json", "User-Agent": "ssh-guard-cti-gateway/2.0" },
    body: JSON.stringify({
      client_id: String(env.GITHUB_OAUTH_CLIENT_ID || "").trim(),
      client_secret: String(env.GITHUB_OAUTH_CLIENT_SECRET || "").trim(),
      code,
      redirect_uri: `${url.origin}/claim/callback`,
    }),
  });
  const tokenJson = await tokenRes.json().catch(() => ({}));
  const accessToken = tokenJson.access_token;
  if (!accessToken) {
    return htmlPage("GitHub 登录失败", `<h1>GitHub OAuth 授权失败</h1><div class="err">${escHtml(tokenJson.error_description || tokenJson.error || "无法获取访问令牌")}</div>`, 400, { "Set-Cookie": clearCookie });
  }

  // Fetch authenticated GitHub login
  const userRes = await fetchImpl("https://api.github.com/user", {
    headers: { Authorization: `Bearer ${accessToken}`, Accept: "application/vnd.github+json", "User-Agent": "ssh-guard-cti-gateway/2.0" },
  });
  const userJson = await userRes.json().catch(() => ({}));
  const login = String(userJson.login || "").trim();
  if (!login) {
    return htmlPage("读取身份失败", `<h1>无法读取 GitHub 用户名</h1><div class="err">请稍后重试。</div>`, 502, { "Set-Cookie": clearCookie });
  }

  // Strictly enforce identity match without burning the claim on mismatch!
  if (login.toLowerCase() !== String(claim.allowed_github_user || "").toLowerCase()) {
    await appendAudit(env, {
      actor: "github:@" + login,
      action: "claim_rejected_mismatch",
      node_id: claim.node_id,
      detail: `expected @${claim.allowed_github_user}`,
    });
    return htmlPage(
      "身份不匹配",
      `<h1>无权领取该凭证 (403)</h1>
       <div class="err">当前登录的 GitHub 账号为 <code>@${escHtml(login)}</code>，与该节点绑定的申请人 <code>@${escHtml(claim.allowed_github_user)}</code> 不符。</div>
       <p class="sub">安全提示：本次尝试未销毁原链接，请切换正确的 GitHub 账号后重新打开原领取链接。</p>`,
      403,
      { "Set-Cookie": clearCookie }
    );
  }

  // Decrypt token & BURN claim immediately before returning!
  let plainToken;
  try {
    plainToken = await decryptText(claim.token_enc, getEncryptionSecret(env));
  } catch (err) {
    return htmlPage("解密失败", `<h1>凭证解密异常</h1><div class="err">${escHtml(err.message)}</div>`, 500, { "Set-Cookie": clearCookie });
  }

  await env.NODES_KV.delete(claimKey);

  const nodeRec = await env.NODES_KV.get("node:" + claim.node_id, "json");
  if (nodeRec) {
    nodeRec.claimed = true;
    nodeRec.claimed_at = Math.floor(Date.now() / 1000);
    await env.NODES_KV.put("node:" + claim.node_id, JSON.stringify(nodeRec));
  }
  await appendAudit(env, {
    actor: "github:@" + login,
    action: "claim_token",
    node_id: claim.node_id,
    detail: "burned one-time claim link",
  });

  const envSnippet =
    `SSH_GUARD_NODE_ID=${claim.node_id}\n` +
    `SSH_GUARD_CTI_ENDPOINT=${claim.gateway_url}\n` +
    `SSH_GUARD_CTI_ENDPOINT_TOKEN=${plainToken}`;

  const setupCmd =
    `sudo mkdir -p /etc/ssh-guard\n` +
    `sudo tee /etc/ssh-guard/report.env > /dev/null << 'EOF'\n` +
    `${envSnippet}\n` +
    `EOF\n` +
    `sudo chown ubuntu:ubuntu /etc/ssh-guard/report.env && sudo chmod 600 /etc/ssh-guard/report.env\n` +
    `sudo systemctl enable --now ssh-guard-report.path ssh-guard-report.timer`;

  return htmlPage(
    "凭证已领取",
    `<h1>节点凭证领取成功（已阅后即焚）</h1>
     <div class="ok">身份核验通过（<code>@${escHtml(login)}</code>）。服务器上的临时明文已立即销毁，请立即复制并保存下方配置！</div>
     <div class="box"><pre>${escHtml(envSnippet)}</pre></div>
     <p class="sub">在你的 ssh-guard 服务器上执行以下命令即可完成配置并开启每 6 小时自动脱敏上报：</p>
     <div class="box"><pre>${escHtml(setupCmd)}</pre></div>
     <div class="warn">切勿将此 Token 提交到公开仓库或分享给他人；如不慎泄露，请在原 GitHub Issue 留言请求管理员立即轮换吊销。</div>`,
    200,
    { "Set-Cookie": clearCookie }
  );
}
