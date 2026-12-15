// Bots.Business MCP for everyone (Cloudflare Worker + OAuth + KV)
// Needs: KV binding "KV" and secret ENC_KEY (long random text).
// Optional personal mode: secrets BB_API_KEY + MCP_SECRET -> /<MCP_SECRET>

const API = "https://api.bots.business/v2";
const te = new TextEncoder();
const b64 = (b) => btoa(String.fromCharCode(...new Uint8Array(b)));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const b64u = (b) => b64(b).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const rand = (n = 32) => b64u(crypto.getRandomValues(new Uint8Array(n)));
const sha = async (s) => b64u(await crypto.subtle.digest("SHA-256", te.encode(s)));
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

async function aesKey(env) {
  return crypto.subtle.importKey("raw", await crypto.subtle.digest("SHA-256", te.encode(env.ENC_KEY)), "AES-GCM", false, ["encrypt", "decrypt"]);
}
async function seal(env, text) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await aesKey(env), te.encode(text));
  return b64(iv) + "." + b64(ct);
}
async function unseal(env, s) {
  const [iv, ct] = s.split(".");
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(iv) }, await aesKey(env), unb64(ct));
  return new TextDecoder().decode(pt);
}

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization,content-type,mcp-protocol-version",
  "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
  "Access-Control-Expose-Headers": "WWW-Authenticate",
};
const json = (d, status = 200, h = {}) =>
  new Response(JSON.stringify(d), { status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store", ...CORS, ...h } });

// ---------- Bots.Business tools ----------
const id = { type: "integer" };
const str = { type: "string" };
const cf = { command: str, bjs_code: str, answer: str, help: str, aliases: str, keyboard_body: str, need_reply: { type: "boolean" } };
const tool = (name, description, properties, required = []) => ({ name, description, inputSchema: { type: "object", properties, required } });

const TOOLS = [
  tool("list_bots", "List my bots", {}),
  tool("list_commands", "List commands of a bot (with code)", { bot_id: id, page: id }, ["bot_id"]),
  tool("create_command", "Create a new command", { bot_id: id, ...cf }, ["bot_id", "command"]),
  tool("edit_command", "Edit a command. Read it first and send all fields to keep", { bot_id: id, command_id: id, ...cf }, ["bot_id", "command_id", "command"]),
  tool("start_bot", "Start (launch) a bot", { bot_id: id }, ["bot_id"]),
  tool("stop_bot", "Stop a running bot", { bot_id: id }, ["bot_id"]),
  tool("get_error_log", "Get error log of a bot", { bot_id: id }, ["bot_id"]),
  tool("create_bot", "Create a new bot. token is the BotFather token", { name: str, token: str }, ["name", "token"]),
  tool("delete_command", "Permanently delete a command. Ask the user to confirm first", { bot_id: id, command_id: id }, ["bot_id", "command_id"]),
];

async function bb(apiKey, method, path, body) {
  const url = new URL(API + path);
  url.searchParams.set("api_key", apiKey);
  const res = await fetch(url, { method, headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  const text = await res.text();
  if (!res.ok) throw new Error(`Bots.Business ${res.status}: ${text.slice(0, 500)}`);
  try {
    return JSON.stringify(JSON.parse(text), (k, v) => (["token", "api_key", "rsa_public_key"].includes(k) ? undefined : v));
  } catch {
    return text;
  }
}

function run(apiKey, name, args) {
  const { bot_id, command_id, page, ...fields } = args;
  const bot = `/bots/${Number(bot_id)}`;
  switch (name) {
    case "list_bots": return bb(apiKey, "GET", "/bots");
    case "list_commands": return bb(apiKey, "GET", `${bot}/commands?page=${Number(page) || 1}`);
    case "create_command": return bb(apiKey, "POST", `${bot}/commands`, fields);
    case "edit_command": return bb(apiKey, "PUT", `${bot}/commands/${Number(command_id)}`, fields);
    case "start_bot": return bb(apiKey, "POST", `${bot}/status`, { status: "start_launch" });
    case "stop_bot": return bb(apiKey, "POST", `${bot}/status`, { status: "start_stopping" });
    case "get_error_log": return bb(apiKey, "GET", `${bot}/error_logs`);
    case "create_bot": return bb(apiKey, "POST", "/bots", { name: args.name, token: args.token });
    case "delete_command": return bb(apiKey, "DELETE", `${bot}/commands/${Number(command_id)}`);
    default: throw new Error("Unknown tool");
  }
}

async function rpc(request, apiKey) {
  let msg;
  try { msg = await request.json(); } catch { return new Response("Bad request", { status: 400, headers: CORS }); }
  if (msg.id === undefined) return new Response(null, { status: 202, headers: CORS });
  const reply = (d) => json({ jsonrpc: "2.0", id: msg.id, ...d });
  if (msg.method === "initialize")
    return reply({ result: { protocolVersion: msg.params?.protocolVersion || "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "bots-business", version: "2.0.0" } } });
  if (msg.method === "ping") return reply({ result: {} });
  if (msg.method === "tools/list") return reply({ result: { tools: TOOLS } });
  if (msg.method === "tools/call") {
    try {
      const text = await run(apiKey, msg.params.name, msg.params.arguments || {});
      return reply({ result: { content: [{ type: "text", text }] } });
    } catch (e) {
      return reply({ result: { content: [{ type: "text", text: e.message }], isError: true } });
    }
  }
  return reply({ error: { code: -32601, message: "Method not found" } });
}

async function mcp(request, env, origin) {
  const m = /^Bearer (.+)$/.exec(request.headers.get("Authorization") || "");
  let apiKey = null;
  if (m) {
    const rec = await env.KV.get("at:" + (await sha(m[1])), "json");
    if (rec) apiKey = await unseal(env, rec.k);
  }
  if (!apiKey)
    return new Response("Unauthorized", { status: 401, headers: { ...CORS, "WWW-Authenticate": `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource"` } });
  if (request.method !== "POST") return new Response(null, { status: 405, headers: CORS });
  return rpc(request, apiKey);
}

// ---------- Pages ----------
const CSS = `:root{color-scheme:light dark;--bg:#fff;--fg:#1a1a1a;--mut:#666;--card:#f4f4f6;--acc:#2f6fed}
@media(prefers-color-scheme:dark){:root{--bg:#141416;--fg:#ececec;--mut:#9a9aa2;--card:#1f1f23;--acc:#6b97ff}}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.6 system-ui,sans-serif}
main{max-width:560px;margin:0 auto;padding:20px 18px 48px}
h1{font-size:1.5rem;margin:.4em 0}h2{font-size:1.1rem;margin:1.6em 0 .4em}
.box{background:var(--card);border-radius:12px;padding:14px 16px;margin:12px 0;word-break:break-all}
code{font-family:ui-monospace,monospace}small,.mut{color:var(--mut)}
input{width:100%;box-sizing:border-box;padding:12px;border-radius:10px;border:1px solid var(--mut);background:var(--bg);color:var(--fg);font-size:16px}
button{padding:12px 18px;border:0;border-radius:10px;background:var(--acc);color:#fff;font-size:16px;margin-top:10px;width:100%}
.err{background:#c0392b22;border:1px solid #c0392b;border-radius:10px;padding:10px 14px}`;

const page = (body, status = 200) =>
  new Response(`<!doctype html><html lang="bn"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>Bots.Business × Claude</title><style>${CSS}</style></head><body><main>${body}</main></body></html>`,
    { status, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer" } });

const home = (origin) => page(`
<h1>Bots.Business × Claude</h1>
<h2>বাংলা</h2>
<p>এই লিংক Claude-এ যোগ করলে Claude আপনার Bots.Business বটের কমান্ড বানাতে, এডিট করতে এবং বট চালু-বন্ধ করতে পারবে।</p>
<div class="box"><code id="u">${esc(origin)}/mcp</code></div>
<button onclick="navigator.clipboard.writeText(document.getElementById('u').textContent);this.textContent='✓ Copied'">Copy link</button>
<ol><li>claude.ai → Settings → Connectors → <b>Add custom connector</b></li>
<li>নাম দিন, উপরের লিংক বসান, <b>Add</b> চাপুন</li>
<li><b>Connect</b> চাপলে এখানে আপনার Bots.Business API key দিন</li></ol>
<h2>English</h2>
<p>Add this link to Claude so it can create and edit commands, and start or stop your Bots.Business bots.</p>
<ol><li>claude.ai → Settings → Connectors → <b>Add custom connector</b></li>
<li>Paste the link above and press <b>Add</b></li>
<li>Press <b>Connect</b> and enter your Bots.Business API key here</li></ol>
<h2>🔒 গোপনীয়তা / Privacy</h2>
<p class="mut">আপনার API key এনক্রিপ্ট করে রাখা হয় এবং শুধু আপনার হয়ে Bots.Business-এ অনুরোধ পাঠাতে ব্যবহার হয়। আমরা এটা কাউকে দিই না। বন্ধ করতে Claude থেকে কানেক্টর মুছুন এবং Bots.Business-এ API key বদলে নিন।<br>
Your API key is stored encrypted and used only to call Bots.Business on your behalf. It is never shared. To stop access, remove the connector in Claude and regenerate your key in Bots.Business.</p>`);

function authPage(p, error) {
  const hid = ["client_id", "redirect_uri", "state", "code_challenge"].map((k) => `<input type="hidden" name="${k}" value="${esc(p[k])}">`).join("");
  return page(`
<h1>Bots.Business × Claude</h1>
<p>বাংলা: Claude-কে আপনার বট ম্যানেজ করতে দিতে Bots.Business API key দিন।<br>English: Enter your Bots.Business API key to let Claude manage your bots.</p>
${error ? `<div class="err">${error}</div>` : ""}
<form method="post">${hid}
<label>API key<input name="api_key" type="password" autocomplete="off" required></label>
<button type="submit">Authorize / অনুমতি দিন</button></form>
<p><small>🔒 এনক্রিপ্ট করে রাখা হয় · Stored encrypted · কাউকে শেয়ার করবেন না / never share it</small></p>`, error ? 400 : 200);
}

// ---------- OAuth ----------
const okRedirect = (u) => { try { const x = new URL(u); return x.protocol === "https:" || x.hostname === "localhost" || x.hostname === "127.0.0.1"; } catch { return false; } };

async function checkAuthParams(env, p) {
  const c = await env.KV.get("c:" + p.client_id, "json");
  if (!c || !c.redirect_uris.includes(p.redirect_uri)) return "Invalid client or redirect_uri";
  if (!p.code_challenge) return "Missing code_challenge";
  return null;
}

async function issue(env, sealedKey, clientId) {
  const at = rand(), rt = rand();
  await env.KV.put("at:" + (await sha(at)), JSON.stringify({ k: sealedKey }), { expirationTtl: 3600 });
  await env.KV.put("rt:" + (await sha(rt)), JSON.stringify({ k: sealedKey, client_id: clientId }), { expirationTtl: 60 * 60 * 24 * 90 });
  return json({ access_token: at, token_type: "Bearer", expires_in: 3600, refresh_token: rt });
}

async function oauth(request, env, origin, p) {
  if (p === "/register" && request.method === "POST") {
    let b; try { b = await request.json(); } catch { return json({ error: "invalid_client_metadata" }, 400); }
    const uris = Array.isArray(b.redirect_uris) ? b.redirect_uris.slice(0, 10) : [];
    if (!uris.length || !uris.every(okRedirect)) return json({ error: "invalid_redirect_uri" }, 400);
    const client_id = rand(16);
    await env.KV.put("c:" + client_id, JSON.stringify({ redirect_uris: uris }), { expirationTtl: 60 * 60 * 24 * 365 });
    return json({ client_id, redirect_uris: uris, client_name: String(b.client_name || "client").slice(0, 80), token_endpoint_auth_method: "none", grant_types: ["authorization_code", "refresh_token"], response_types: ["code"] }, 201);
  }

  if (p === "/authorize") {
    let q;
    if (request.method === "POST") q = Object.fromEntries(await request.formData());
    else q = Object.fromEntries(new URL(request.url).searchParams);
    const params = { client_id: q.client_id, redirect_uri: q.redirect_uri, state: q.state || "", code_challenge: q.code_challenge };
    if (request.method === "GET" && (q.response_type !== "code" || q.code_challenge_method !== "S256"))
      return page("<h1>Error</h1><p>Unsupported request.</p>", 400);
    const bad = await checkAuthParams(env, params);
    if (bad) return page(`<h1>Error</h1><p>${esc(bad)}</p>`, 400);
    if (request.method === "GET") return authPage(params);

    const apiKey = String(q.api_key || "").trim();
    let valid = false;
    try {
      const r = await fetch(`${API}/bots?api_key=${encodeURIComponent(apiKey)}`);
      valid = apiKey.length > 5 && r.ok;
    } catch {}
    if (!valid) return authPage(params, "API key ঠিক নয় / Invalid API key.");
    const code = rand();
    await env.KV.put("code:" + (await sha(code)), JSON.stringify({ k: await seal(env, apiKey), client_id: params.client_id, redirect_uri: params.redirect_uri, challenge: params.code_challenge }), { expirationTtl: 600 });
    const to = new URL(params.redirect_uri);
    to.searchParams.set("code", code);
    if (params.state) to.searchParams.set("state", params.state);
    return Response.redirect(to.toString(), 302);
  }

  if (p === "/token" && request.method === "POST") {
    const ct = request.headers.get("content-type") || "";
    const f = ct.includes("json") ? await request.json() : Object.fromEntries(await request.formData());
    if (f.grant_type === "authorization_code") {
      const key = "code:" + (await sha(String(f.code || "")));
      const rec = await env.KV.get(key, "json");
      if (rec) await env.KV.delete(key);
      if (!rec || rec.client_id !== f.client_id || rec.redirect_uri !== f.redirect_uri || (await sha(String(f.code_verifier || ""))) !== rec.challenge)
        return json({ error: "invalid_grant" }, 400);
      return issue(env, rec.k, rec.client_id);
    }
    if (f.grant_type === "refresh_token") {
      const key = "rt:" + (await sha(String(f.refresh_token || "")));
      const rec = await env.KV.get(key, "json");
      if (!rec || (f.client_id && rec.client_id !== f.client_id)) return json({ error: "invalid_grant" }, 400);
      await env.KV.delete(key);
      return issue(env, rec.k, rec.client_id);
    }
    return json({ error: "unsupported_grant_type" }, 400);
  }
  return null;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = url.origin, p = url.pathname;
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });

    // optional personal mode (your own key, secret path)
    if (env.MCP_SECRET && env.BB_API_KEY && p === `/${env.MCP_SECRET}`)
      return request.method === "POST" ? rpc(request, env.BB_API_KEY) : new Response(null, { status: 405 });

    if (p === "/") return home(origin);
    if (p.startsWith("/.well-known/oauth-protected-resource"))
      return json({ resource: `${origin}/mcp`, authorization_servers: [origin], bearer_methods_supported: ["header"] });
    if (p.startsWith("/.well-known/oauth-authorization-server"))
      return json({ issuer: origin, authorization_endpoint: `${origin}/authorize`, token_endpoint: `${origin}/token`, registration_endpoint: `${origin}/register`, response_types_supported: ["code"], grant_types_supported: ["authorization_code", "refresh_token"], code_challenge_methods_supported: ["S256"], token_endpoint_auth_methods_supported: ["none"] });

    if (!env.KV || !env.ENC_KEY) return json({ error: "server_not_configured: add KV binding and ENC_KEY secret" }, 500);
    if (p === "/mcp") return mcp(request, env, origin);
    const r = await oauth(request, env, origin, p);
    return r || new Response("Not found", { status: 404 });
  },
};
