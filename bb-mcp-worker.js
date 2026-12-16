// Bots.Business Hub: accounts, dashboard and MCP (Cloudflare Worker + KV)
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
const MAX_ACC = 5;
const COPY_LIMIT = 15; // Cloudflare free plan allows 50 outgoing requests per call
const id = { type: "integer" };
const str = { type: "string" };
const acct = { type: "string", description: "Account label or id. Optional when only one account is linked" };
const cf = { command: str, bjs_code: str, answer: str, help: str, aliases: str, keyboard_body: str, need_reply: { type: "boolean" } };
const tool = (name, description, properties, required = []) => ({ name, description, inputSchema: { type: "object", properties: { ...properties }, required } });
const withAcc = (name, d, p, r) => tool(name, d, { account: acct, ...p }, r);

const TOOLS = [
  tool("list_accounts", "List the Bots.Business accounts linked to this user", {}),
  withAcc("list_bots", "List bots. Without account, lists bots of all linked accounts", {}),
  withAcc("list_commands", "List commands of a bot (with code)", { bot_id: id, page: id }, ["bot_id"]),
  withAcc("create_command", "Create a new command", { bot_id: id, ...cf }, ["bot_id", "command"]),
  withAcc("edit_command", "Edit a command. Read it first and send all fields to keep", { bot_id: id, command_id: id, ...cf }, ["bot_id", "command_id", "command"]),
  withAcc("start_bot", "Start (launch) a bot", { bot_id: id }, ["bot_id"]),
  withAcc("stop_bot", "Stop a running bot", { bot_id: id }, ["bot_id"]),
  withAcc("get_error_log", "Get error log of a bot", { bot_id: id }, ["bot_id"]),
  withAcc("create_bot", "Create a new bot. token is the BotFather token", { name: str, token: str }, ["name", "token"]),
  withAcc("delete_command", "Permanently delete a command. Ask the user to confirm first", { bot_id: id, command_id: id }, ["bot_id", "command_id"]),
  tool("copy_commands", `Copy commands (with code) from one bot to another, also across linked accounts. Skips commands that already exist. Copies at most ${COPY_LIMIT} per call; call again if remaining > 0`,
    { from_account: acct, from_bot_id: id, to_account: acct, to_bot_id: id }, ["from_bot_id", "to_bot_id"]),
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
const asArray = (j) => (Array.isArray(j) ? j : j?.data || j?.commands || j?.bots || []);
const bbJson = async (...a) => JSON.parse(await bb(...a));

function pickAccount(accounts, ref) {
  if (!accounts.length) throw new Error("No Bots.Business account is linked yet. Add one on the website dashboard.");
  if (ref === undefined || ref === null || ref === "") {
    if (accounts.length === 1) return accounts[0];
    throw new Error("Several accounts are linked. Say which one: " + accounts.map((a) => a.label).join(", "));
  }
  const r = String(ref).toLowerCase();
  const a = accounts.find((x) => x.id === ref || x.label.toLowerCase() === r);
  if (!a) throw new Error("Unknown account. Linked: " + accounts.map((x) => x.label).join(", "));
  return a;
}

async function fetchAllCommands(key, botId) {
  const seen = new Map();
  for (let page = 1; page <= 3; page++) {
    const arr = asArray(await bbJson(key, "GET", `/bots/${Number(botId)}/commands?page=${page}`));
    const before = seen.size;
    for (const c of arr) seen.set(c.id ?? c.command, c);
    if (!arr.length || seen.size === before) break;
  }
  return [...seen.values()];
}

const CMD_FIELDS = ["command", "bjs_code", "answer", "help", "aliases", "keyboard_body", "need_reply"];
const cmdBody = (d) => { const o = {}; for (const f of CMD_FIELDS) if (d[f] !== undefined && d[f] !== null) o[f] = d[f]; return o; };

async function applyCommands(kb, toBotId, items, getBody) {
  const dst = await fetchAllCommands(kb, toBotId);
  const have = new Set(dst.map((c) => String(c.command).toLowerCase()));
  const todo = items.filter((c) => !have.has(String(c.command).toLowerCase()));
  const batch = todo.slice(0, COPY_LIMIT);
  const created = [], failed = [];
  for (const c of batch) {
    try {
      const body = await getBody(c);
      await bb(kb, "POST", `/bots/${Number(toBotId)}/commands`, body);
      created.push(body.command);
    } catch (e) {
      failed.push({ command: c.command, error: e.message.slice(0, 160) });
    }
  }
  return { already_existed: items.length - todo.length, created, failed, remaining: todo.length - batch.length };
}

async function copyCommands(env, accounts, p) {
  const A = pickAccount(accounts, p.from_account), B = pickAccount(accounts, p.to_account);
  if (A.id === B.id && Number(p.from_bot_id) === Number(p.to_bot_id)) throw new Error("Source and destination are the same bot");
  const ka = await unseal(env, A.k), kb = await unseal(env, B.k);
  const src = await fetchAllCommands(ka, p.from_bot_id);
  const r = await applyCommands(kb, p.to_bot_id, src, async (c) => {
    let d = c;
    if (d.bjs_code === undefined && d.id) { const j = await bbJson(ka, "GET", `/bots/${Number(p.from_bot_id)}/commands/${Number(d.id)}`); d = j.data || j; }
    return cmdBody(d);
  });
  return { source_total: src.length, ...r };
}

async function snapshotCommands(key, botId) {
  const list = await fetchAllCommands(key, botId);
  const out = []; let fetched = 0;
  for (const c of list) {
    let d = c;
    if (d.bjs_code === undefined && d.id) {
      if (++fetched > 35) throw new Error("TOOMANY");
      const j = await bbJson(key, "GET", `/bots/${Number(botId)}/commands/${Number(d.id)}`); d = j.data || j;
    }
    out.push(cmdBody(d));
  }
  return out;
}

function runTool(apiKey, name, args) {
  const { bot_id, command_id, page, account, ...fields } = args;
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

async function run(env, accounts, name, args) {
  if (name === "list_accounts") return JSON.stringify(accounts.map((a) => ({ id: a.id, label: a.label })));
  if (name === "copy_commands") return JSON.stringify(await copyCommands(env, accounts, args));
  if (name === "list_bots" && !args.account && accounts.length > 1) {
    const out = [];
    for (const a of accounts) out.push({ account: a.label, bots: JSON.parse(await runTool(await unseal(env, a.k), "list_bots", {})) });
    return JSON.stringify(out);
  }
  const a = pickAccount(accounts, args.account);
  return runTool(await unseal(env, a.k), name, args);
}

async function rpc(request, env, accounts) {
  let msg;
  try { msg = await request.json(); } catch { return new Response("Bad request", { status: 400, headers: CORS }); }
  if (msg.id === undefined) return new Response(null, { status: 202, headers: CORS });
  const reply = (d) => json({ jsonrpc: "2.0", id: msg.id, ...d });
  if (msg.method === "initialize")
    return reply({ result: { protocolVersion: msg.params?.protocolVersion || "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "bots-business-hub", version: "3.0.0" } } });
  if (msg.method === "ping") return reply({ result: {} });
  if (msg.method === "tools/list") return reply({ result: { tools: TOOLS } });
  if (msg.method === "tools/call") {
    try {
      const text = await run(env, accounts, msg.params.name, msg.params.arguments || {});
      return reply({ result: { content: [{ type: "text", text }] } });
    } catch (e) {
      return reply({ result: { content: [{ type: "text", text: e.message }], isError: true } });
    }
  }
  return reply({ error: { code: -32601, message: "Method not found" } });
}

async function mcp(request, env, origin) {
  const m = /^Bearer (.+)$/.exec(request.headers.get("Authorization") || "");
  let rec = null;
  if (m) rec = await env.KV.get("at:" + (await sha(m[1])), "json");
  if (!rec)
    return new Response("Unauthorized", { status: 401, headers: { ...CORS, "WWW-Authenticate": `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource"` } });
  if (request.method !== "POST") return new Response(null, { status: 405, headers: CORS });
  return rpc(request, env, await getAccounts(env, rec.uid));
}

// ---------- Users, sessions ----------
const getAccounts = async (env, uid) => (await env.KV.get("acc:" + uid, "json")) || [];
const putAccounts = (env, uid, list) => env.KV.put("acc:" + uid, JSON.stringify(list));

async function hashPw(pw, salt) {
  const k = await crypto.subtle.importKey("raw", te.encode(pw), "PBKDF2", false, ["deriveBits"]);
  return b64(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: 100000 }, k, 256));
}
const same = (a, b) => { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; };

const cookiesOf = (req) => {
  const o = {};
  for (const p of (req.headers.get("Cookie") || "").split(";")) { const i = p.indexOf("="); if (i > 0) o[p.slice(0, i).trim()] = p.slice(i + 1).trim(); }
  return o;
};
async function sessionUser(req, env) {
  const sid = cookiesOf(req).sid;
  if (!sid) return null;
  const s = await env.KV.get("s:" + (await sha(sid)), "json");
  const u = s && (await env.KV.get("uid:" + s.uid, "json"));
  return u ? { uid: s.uid, email: u.email } : null;
}
async function startSession(env, uid) {
  const sid = rand();
  await env.KV.put("s:" + (await sha(sid)), JSON.stringify({ uid }), { expirationTtl: 60 * 60 * 24 * 30 });
  return `sid=${sid}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=2592000`;
}
const go = (loc, h = {}) => new Response(null, { status: 303, headers: { Location: loc, "Cache-Control": "no-store", ...h } });
const safeNext = (n) => (typeof n === "string" && n.startsWith("/") && !n.startsWith("//") && !n.startsWith("/\\") ? n : "/dashboard");
const sameOrigin = (req, origin) => {
  const f = req.headers.get("Sec-Fetch-Site");
  if (f) return f === "same-origin";
  const o = req.headers.get("Origin");
  if (o && o !== "null") return o === origin;
  const r = req.headers.get("Referer");
  return !!r && r.startsWith(origin + "/");
};
async function limited(env, key, max = 10) {
  const k = "rl:" + (await sha(key));
  const n = Number(await env.KV.get(k)) || 0;
  if (n >= max) return true;
  await env.KV.put(k, String(n + 1), { expirationTtl: 900 });
  return false;
}
const validKey = async (apiKey) => { try { return apiKey.length > 5 && (await fetch(`${API}/bots?api_key=${encodeURIComponent(apiKey)}`)).ok; } catch { return false; } };

// ---------- Pages ----------
const t = (bn, en) => `<span class="bn">${bn}</span><span class="en">${en}</span>`;
const CSS = `:root{color-scheme:light dark;--bg:#EDF2F7;--ink:#0E1A2B;--mut:#51627A;--line:#CBD6E3;--panel:#fff;--acc:#1673A8;--onacc:#fff;--amb:#E8A317;--bad:#B3261E}
@media(prefers-color-scheme:dark){:root{--bg:#0A121D;--ink:#E7EEF6;--mut:#93A4BA;--line:#22324A;--panel:#121D2C;--acc:#4DB3E6;--onacc:#06121D;--amb:#F2B544;--bad:#FF8A80}}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--ink);font:17px/1.75 "Hind Siliguri",system-ui,sans-serif}
main{max-width:34rem;margin:0 auto;padding:18px 20px 56px}
.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:30px}
.brand{font:700 1.05rem/1 "Baloo Da 2",system-ui,sans-serif}
.lang{display:flex;border:1px solid var(--line);border-radius:999px;padding:2px}
.lang button{all:unset;cursor:pointer;padding:3px 12px;border-radius:999px;font-size:.85rem}
html[data-l=bn] .lang [data-set=bn],html[data-l=en] .lang [data-set=en]{background:var(--ink);color:var(--bg)}
html[data-l=bn] .en,html[data-l=en] .bn{display:none}
h1{font:700 clamp(2rem,8vw,2.7rem)/1.2 "Baloo Da 2",system-ui,sans-serif;margin:.5em 0 .3em}
h2{font:700 1.25rem/1.3 "Baloo Da 2",system-ui,sans-serif;margin:2.3em 0 .7em}
p{margin:.5em 0}.mut{color:var(--mut)}
.wire{display:flex;align-items:center;margin:6px 0 18px}
.node{border:1.5px solid var(--ink);border-radius:10px;padding:6px 12px;font:600 .95rem/1.2 "Baloo Da 2",system-ui,sans-serif;white-space:nowrap;background:var(--panel)}
.node.c{background:var(--ink);color:var(--bg)}
.line{flex:1;height:2px;min-width:28px;position:relative;margin:0 6px;background:repeating-linear-gradient(90deg,var(--acc) 0 8px,transparent 8px 14px);transform-origin:left;animation:draw .9s .1s ease-out both}
.line::after{content:"";position:absolute;right:-6px;top:50%;width:11px;height:11px;margin-top:-5.5px;border-radius:50%;background:var(--amb)}
.go .line{animation:flow .5s linear infinite}
@keyframes draw{from{transform:scaleX(0)}to{transform:scaleX(1)}}
@keyframes flow{to{background-position:14px 0}}
.lbl{font-weight:600;margin:26px 0 6px}
.link{display:flex;border:1.5px solid var(--ink);border-radius:12px;overflow:hidden;background:var(--panel)}
.link code{flex:1;min-width:0;padding:12px 14px;font:.92rem/1.45 ui-monospace,Menlo,monospace;word-break:break-all;align-self:center}
.link button{border:0;border-left:1.5px solid var(--ink);background:var(--ink);color:var(--bg);padding:0 18px;font:600 1rem "Hind Siliguri",system-ui,sans-serif;cursor:pointer;min-width:4.6rem}
button .ok{display:none}button.done .ok{display:inline}button.done .idle{display:none}
.steps{list-style:none;margin:0;padding:0;counter-reset:s}
.steps li{position:relative;padding:0 0 20px 46px;counter-increment:s}
.steps li::before{content:counter(s);position:absolute;left:0;top:2px;width:30px;height:30px;border-radius:50%;border:1.5px solid var(--ink);display:grid;place-items:center;font:600 .9rem/1 "Baloo Da 2",system-ui,sans-serif;background:var(--bg)}
.steps li::after{content:"";position:absolute;left:15px;top:36px;bottom:4px;width:1.5px;background:var(--line)}
.steps li:last-child{padding-bottom:0}.steps li:last-child::after{display:none}
.can{list-style:none;margin:0;padding:0}
.can li{padding:9px 0;border-top:1px solid var(--line)}.can li:last-child{border-bottom:1px solid var(--line)}
.note{border-left:3px solid var(--amb);padding:2px 0 2px 14px;margin:14px 0}
label.lbl{display:block}
.field{display:flex;border:1.5px solid var(--ink);border-radius:12px;background:var(--panel);overflow:hidden}
.field:focus-within{outline:3px solid var(--acc);outline-offset:2px}
.field input{flex:1;min-width:0;border:0;background:transparent;color:var(--ink);padding:14px;font:1rem ui-monospace,Menlo,monospace;outline:0}
.field button{border:0;background:transparent;color:var(--acc);padding:0 16px;font:600 .95rem "Hind Siliguri",system-ui,sans-serif;cursor:pointer}
.cta{width:100%;margin-top:18px;border:0;border-radius:12px;background:var(--acc);color:var(--onacc);font:700 1.1rem "Baloo Da 2",system-ui,sans-serif;padding:13px;cursor:pointer}
.err{border-left:3px solid var(--bad);padding:2px 0 2px 14px;margin:16px 0;color:var(--bad);font-weight:600}
.msg{max-width:90%;padding:10px 14px;border-radius:14px;margin:8px 0;font-size:.97rem;line-height:1.65}
.msg.me{margin-left:auto;background:var(--ink);color:var(--bg);border-bottom-right-radius:4px}
.msg.ai{background:var(--panel);border:1px solid var(--line);border-bottom-left-radius:4px}
details{border-top:1px solid var(--line)}details:last-of-type{border-bottom:1px solid var(--line)}
summary{cursor:pointer;padding:12px 0;font-weight:600;list-style:none;display:flex;justify-content:space-between;gap:12px}
summary::-webkit-details-marker{display:none}summary::after{content:"+";color:var(--acc);font-weight:700}
details[open] summary::after{content:"\\2013"}details p{margin:0 0 14px;color:var(--mut)}
.foot{margin-top:44px;font-size:.85rem;color:var(--mut)}
.nav{display:flex;gap:18px;align-items:center;margin:-14px 0 22px;font-size:.95rem}.nav form{margin:0}
a{color:var(--acc)}.lnk{all:unset;cursor:pointer;color:var(--acc)}
select,.in{width:100%;padding:12px 14px;border-radius:12px;border:1.5px solid var(--ink);background:var(--panel);color:var(--ink);font:1rem "Hind Siliguri",system-ui,sans-serif}
.btn2{display:inline-block;border:1.5px solid var(--ink);border-radius:12px;padding:9px 16px;color:var(--ink);text-decoration:none;font:600 1rem "Hind Siliguri",system-ui,sans-serif;background:transparent;cursor:pointer}
.btn1{display:inline-block;border:0;border-radius:12px;padding:10px 18px;background:var(--acc);color:var(--onacc);text-decoration:none;font:700 1rem "Baloo Da 2",system-ui,sans-serif;cursor:pointer}
.row{display:flex;gap:10px;flex-wrap:wrap;margin:16px 0}
.acc{border-top:1px solid var(--line);padding:14px 0}
.acc h3{margin:0 0 4px;font:700 1.1rem "Baloo Da 2",system-ui,sans-serif;display:flex;justify-content:space-between;align-items:center;gap:8px}
.bot{display:flex;justify-content:space-between;gap:8px;padding:4px 0;font-size:.96rem}.st{color:var(--mut)}
.good{border-left:3px solid #2e9d5b;padding:2px 0 2px 14px;margin:16px 0}
:focus-visible{outline:3px solid var(--acc);outline-offset:2px}
@media(prefers-reduced-motion:reduce){.line,.go .line{animation:none}}`;

const SCRIPT = `document.querySelectorAll('[data-set]').forEach(b=>b.onclick=()=>{document.documentElement.dataset.l=b.dataset.set;document.documentElement.lang=b.dataset.set});
const c=document.getElementById('copy');if(c)c.onclick=()=>{navigator.clipboard.writeText(document.getElementById('u').textContent);c.classList.add('done');setTimeout(()=>c.classList.remove('done'),1800)};
const s=document.getElementById('show');if(s)s.onclick=()=>{const i=document.getElementById('k');i.type=i.type==='password'?'text':'password';s.classList.toggle('done')};
const f=document.querySelector('form');if(f)f.onsubmit=()=>document.querySelector('.wire').classList.add('go');`;

const FONTS = "https://fonts.googleapis.com/css2?family=Baloo+Da+2:wght@600;700&family=Hind+Siliguri:wght@400;600&display=swap";


const page = (body, status = 200, o = {}) => {
  const nav = o.user
    ? `<nav class="nav"><a href="/dashboard">${t("ড্যাশবোর্ড", "Dashboard")}</a><a href="/copy">${t("কপি", "Copy")}</a><a href="/transfer">${t("ট্রান্সফার", "Transfer")}</a><form method="post" action="/logout"><button class="lnk" type="submit">${t("লগআউট", "Log out")}</button></form></nav>`
    : "";
  return new Response(`<!doctype html><html lang="bn" data-l="bn"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>Bots.Business + Claude</title><link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link rel="stylesheet" href="${FONTS}"><style>${CSS}</style></head><body><main><div class="top"><a class="brand" href="/" style="color:inherit;text-decoration:none">Bots.Business + Claude</a><div class="lang"><button type="button" data-set="bn">বাংলা</button><button type="button" data-set="en">EN</button></div></div>${nav}${body}</main><script>${SCRIPT}</script></body></html>`,
    { status, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "X-Frame-Options": "DENY", "Referrer-Policy": "same-origin", ...(o.headers || {}) } });
};

const wire = `<div class="wire" aria-hidden="true"><span class="node">Bots.Business</span><i class="line"></i><span class="node c">Claude</span></div>`;
const hidden = (o) => Object.entries(o).map(([k, v]) => `<input type="hidden" name="${esc(k)}" value="${esc(v)}">`).join("");
const err = (e) => (e ? `<div class="err" role="alert">${e}</div>` : "");

const home = (origin, user) => page(`
${wire}
<h1>${t("Claude দিয়ে আপনার বট চালান", "Run your bots with Claude")}</h1>
<p class="mut">${t("আপনার Bots.Business অ্যাকাউন্ট (এক বা একাধিক) এখানে যুক্ত করুন। ড্যাশবোর্ড থেকে বা Claude দিয়ে বট দেখুন, কমান্ড বানান, আর এক বট থেকে আরেক বটে কোড কপি করুন।", "Link one or more Bots.Business accounts here. From the dashboard or through Claude, view bots, build commands and copy code from one bot to another.")}</p>
<div class="row">${user
  ? `<a class="btn1" href="/dashboard">${t("ড্যাশবোর্ড", "Dashboard")}</a>`
  : `<a class="btn1" href="/register">${t("রেজিস্ট্রেশন", "Register")}</a><a class="btn2" href="/login">${t("লগইন", "Log in")}</a>`}</div>

<h2>${t("এভাবে কাজ করে", "How it feels")}</h2>
<p class="mut">${t("উদাহরণ: আপনি আইডিয়া বলেন, বাকিটা Claude করে।", "Example: you share the idea, Claude does the rest.")}</p>
<div class="chat">
<div class="msg me">${t("আমার রেফারেল বটে দিনে একবার ১০ কয়েন বোনাসের কমান্ড যোগ করো।", "Add a command to my referral bot that gives 10 coins once a day.")}</div>
<div class="msg ai">${t("পুরোনো কোড পড়ে নিলাম। /bonus নামে নতুন কমান্ড বানাব, দিনে একবারের সীমা থাকবে। বসিয়ে দেব?", "I read the existing code. I will add a /bonus command limited to once a day. Shall I install it?")}</div>
<div class="msg me">${t("হ্যাঁ", "Yes")}</div>
<div class="msg ai">${t("কমান্ড বসানো হয়েছে। বট চালু আছে, error log-ও ফাঁকা।", "The command is installed. The bot is running and the error log is empty.")}</div>
</div>

<h2>${t("শুরু করার ধাপ", "Getting started")}</h2>
<ol class="steps">
<li>${t("<b>রেজিস্ট্রেশন</b> করে ড্যাশবোর্ডে আপনার Bots.Business API key যুক্ত করুন।", "<b>Register</b> and add your Bots.Business API key in the dashboard.")}</li>
<li>${t("claude.ai-তে <b>Settings > Connectors > Add custom connector</b> খুলে নিচের লিংক বসান।", "On claude.ai open <b>Settings > Connectors > Add custom connector</b> and paste the link below.")}</li>
<li>${t("<b>Connect</b> চাপলে এই সাইটে লগইন করে অনুমতি দিন। সংযোগ শেষ।", "Press <b>Connect</b>, log in here and allow access. You are connected.")}</li>
</ol>
<p class="lbl">${t("Claude-এ যে লিংক দেবেন", "The link to add in Claude")}</p>
<div class="link"><code id="u">${esc(origin)}/mcp</code><button type="button" id="copy"><span class="idle">${t("কপি", "Copy")}</span><span class="ok">✓</span></button></div>

<h2>${t("যা করা যায়", "What you can do")}</h2>
<ul class="can">
<li>${t("একাধিক Bots.Business অ্যাকাউন্ট এক জায়গায় রাখা", "Keep several Bots.Business accounts in one place")}</li>
<li>${t("এক বট থেকে আরেক বটে (এমনকি আরেক অ্যাকাউন্টে) কমান্ড কপি করা", "Copy commands from one bot to another, even across accounts")}</li>
<li>${t("Claude দিয়ে কমান্ড বানানো, এডিট করা ও error log দেখে ভুল ঠিক করা", "Build and edit commands with Claude and fix bugs from error logs")}</li>
<li>${t("বট চালু ও বন্ধ করা; মুছার আগে আপনার অনুমতি নেওয়া হয়", "Start and stop bots; deleting always asks you first")}</li>
</ul>

<h2>${t("আপনার key কীভাবে সুরক্ষিত থাকে", "How your key is handled")}</h2>
<div class="note">
<p>${t("API key এনক্রিপ্ট করে রাখা হয় এবং শুধু আপনার হয়ে Bots.Business-এ অনুরোধ পাঠাতে ব্যবহার হয়। পাসওয়ার্ড হ্যাশ করে রাখা হয়। কিছুই কারও সাথে শেয়ার করা হয় না, আর Claude-এর চ্যাটে key দেখা যায় না।", "API keys are stored encrypted and used only to send requests to Bots.Business on your behalf. Passwords are stored hashed. Nothing is shared, and keys never appear in the Claude chat.")}</p>
<p>${t("সংযোগ বন্ধ করতে ড্যাশবোর্ড থেকে অ্যাকাউন্ট মুছুন এবং Bots.Business-এ key বদলে নিন।", "To end access, remove the account in the dashboard and regenerate your key in Bots.Business.")}</p>
</div>

<p class="foot">${t("এটা একটি স্বাধীন প্রকল্প। Bots.Business বা Anthropic-এর অফিসিয়াল সেবা নয়।", "This is an independent project. It is not an official service of Bots.Business or Anthropic.")}</p>`, 200, { user });

function authPage(kind, { next, error, email } = {}, status = 200) {
  const reg = kind === "register";
  return page(`
<h1>${reg ? t("রেজিস্ট্রেশন", "Create your account") : t("লগইন", "Log in")}</h1>
${err(error)}
<form method="post" action="/${kind}">${hidden({ next: next || "/dashboard" })}
<label class="lbl" for="e">${t("ইমেইল", "Email")}</label>
<input class="in" id="e" name="email" type="email" autocomplete="email" value="${esc(email || "")}" required>
<label class="lbl" for="p">${t("পাসওয়ার্ড", "Password")}${reg ? " " + t("(কমপক্ষে ৮ অক্ষর)", "(at least 8 characters)") : ""}</label>
<input class="in" id="p" name="password" type="password" autocomplete="${reg ? "new-password" : "current-password"}" minlength="8" required>
<button class="cta" type="submit">${reg ? t("রেজিস্ট্রেশন করুন", "Register") : t("লগইন করুন", "Log in")}</button>
</form>
<p class="mut">${reg ? t("আগে থেকে অ্যাকাউন্ট আছে?", "Already have an account?") + ` <a href="/login?next=${encodeURIComponent(next || "/dashboard")}">${t("লগইন", "Log in")}</a>` : t("নতুন?", "New here?") + ` <a href="/register?next=${encodeURIComponent(next || "/dashboard")}">${t("রেজিস্ট্রেশন", "Register")}</a>`}</p>
${reg ? `<div class="note"><p>${t("সতর্কতা: পাসওয়ার্ড ভুলে গেলে এখনো রিসেট করার ব্যবস্থা নেই, তাই মনে রাখুন।", "Note: password reset is not available yet, so keep your password safe.")}</p></div>` : ""}`, status);
}

async function botLists(env, accounts) {
  return Promise.all(accounts.map(async (a) => {
    try { return { a, bots: asArray(JSON.parse(await bb(await unseal(env, a.k), "GET", "/bots"))) }; }
    catch { return { a, bots: [], failed: true }; }
  }));
}

async function dashboard(env, origin, user, q = {}, error) {
  const accounts = await getAccounts(env, user.uid);
  const lists = await botLists(env, accounts);
  const rows = lists.map(({ a, bots, failed }) => `
<div class="acc"><h3><span>${esc(a.label)}</span><form method="post" action="/accounts/remove" onsubmit="return confirm('Remove?')">${hidden({ id: a.id })}<button class="lnk" type="submit">${t("মুছুন", "Remove")}</button></form></h3>
${failed ? `<p class="mut">${t("বট আনা যায়নি। key বদলে থাকলে অ্যাকাউন্টটি মুছে আবার যুক্ত করুন।", "Could not load bots. If the key changed, remove and add the account again.")}</p>` : ""}
${bots.map((b) => `<div class="bot"><span>${esc(b.name || "(no name)")} <small class="st">#${esc(b.id)}</small></span><span class="st">${esc(b.status || "-")}</span></div>`).join("") || (failed ? "" : `<p class="mut">${t("কোনো বট নেই", "No bots")}</p>`)}</div>`).join("");
  return page(`
<h1>${t("ড্যাশবোর্ড", "Dashboard")}</h1>
<p class="mut">${esc(user.email)}</p>
${err(error)}
<h2>${t("আপনার Bots.Business অ্যাকাউন্ট", "Your Bots.Business accounts")}</h2>
${rows || `<p class="mut">${t("এখনো কোনো অ্যাকাউন্ট যুক্ত নেই।", "No account linked yet.")}</p>`}
${accounts.length < MAX_ACC ? `
<form method="post" action="/accounts/add" class="acc">${hidden({ next: q.next || "" })}
<label class="lbl" for="l">${t("নাম (যেকোনো)", "Name (anything)")}</label>
<input class="in" id="l" name="label" maxlength="30" placeholder="Main">
<label class="lbl" for="k">Bots.Business API key</label>
<div class="field"><input id="k" name="api_key" type="password" autocomplete="off" autocapitalize="off" spellcheck="false" required><button type="button" id="show"><span class="idle">${t("দেখান", "Show")}</span><span class="ok">${t("লুকান", "Hide")}</span></button></div>
<button class="cta" type="submit">${t("অ্যাকাউন্ট যুক্ত করুন", "Add account")}</button></form>` : `<p class="mut">${t("সর্বোচ্চ ৫টি অ্যাকাউন্ট।", "Maximum 5 accounts.")}</p>`}
<h2>${t("Claude-এর সাথে যুক্ত করুন", "Connect Claude")}</h2>
<p class="mut">${t("claude.ai > Settings > Connectors > Add custom connector-এ এই লিংক দিন:", "In claude.ai > Settings > Connectors > Add custom connector use this link:")}</p>
<div class="link"><code id="u">${esc(origin)}/mcp</code><button type="button" id="copy"><span class="idle">${t("কপি", "Copy")}</span><span class="ok">✓</span></button></div>
${accounts.length > 1 ? `<div class="row"><a class="btn2" href="/copy">${t("কমান্ড কপি করুন", "Copy commands")}</a></div>` : ""}`, error ? 400 : 200, { user });
}

async function copyPage(env, user, result, error) {
  const accounts = await getAccounts(env, user.uid);
  const lists = await botLists(env, accounts);
  const opts = lists.flatMap(({ a, bots }) => bots.map((b) => `<option value="${esc(a.id)}:${esc(b.id)}">${esc(a.label)} - ${esc(b.name || "bot")} (#${esc(b.id)})</option>`)).join("");
  const res = result ? `<div class="good"><p>${t("কপি হয়েছে", "Copied")}: <b>${result.created.length}</b> · ${t("আগে থেকেই ছিল", "already there")}: <b>${result.already_existed}</b> · ${t("ব্যর্থ", "failed")}: <b>${result.failed.length}</b></p>
${result.failed.map((f) => `<p class="mut">${esc(f.command)}: ${esc(f.error)}</p>`).join("")}
${result.remaining ? `<p>${t("আরও", "More")} <b>${result.remaining}</b> ${t("বাকি আছে, আবার চালান।", "remaining, run it again.")}</p>` : ""}</div>` : "";
  return page(`
<h1>${t("কমান্ড কপি", "Copy commands")}</h1>
<p class="mut">${t("এক বটের সব কমান্ড ও কোড আরেক বটে কপি হয়। গন্তব্যে একই নামের কমান্ড থাকলে সেটা বাদ যায়, কিছু মুছে বা বদলে যায় না।", "All commands and code from one bot are copied to another. Commands that already exist at the destination are skipped, nothing is overwritten or deleted.")}</p>
${err(error)}${res}
${opts ? `<form method="post" action="/copy">
<label class="lbl" for="f">${t("যেখান থেকে", "From")}</label><select id="f" name="from">${opts}</select>
<label class="lbl" for="d">${t("যেখানে", "To")}</label><select id="d" name="to">${opts}</select>
<button class="cta" type="submit">${t("কপি করুন", "Copy")}</button></form>` : `<p class="mut">${t("আগে ড্যাশবোর্ডে অ্যাকাউন্ট যুক্ত করুন।", "Add an account in the dashboard first.")}</p>`}`, error ? 400 : 200, { user });
}


// ---------- Transfer to another user (secret link) ----------
const TR_TTL = 60 * 60 * 24 * 7;

async function transferPage(env, user, o = {}) {
  const accounts = await getAccounts(env, user.uid);
  const lists = await botLists(env, accounts);
  const opts = lists.flatMap(({ a, bots }) => bots.map((b) => `<option value="${esc(a.id)}:${esc(b.id)}">${esc(a.label)} - ${esc(b.name || "bot")} (#${esc(b.id)})</option>`)).join("");
  const outs = (await env.KV.get("out:" + user.uid, "json")) || [];
  const rows = await Promise.all(outs.slice().reverse().map(async (x) => {
    const alive = await env.KV.get("tr:" + x.h);
    return `<div class="bot"><span>${esc(x.bot)} <small class="st">${x.n} ${t("কমান্ড", "commands")}</small></span>${alive
      ? `<form method="post" action="/transfer/cancel">${hidden({ h: x.h })}<button class="lnk" type="submit">${t("বাতিল", "Cancel")}</button></form>`
      : `<span class="st">${t("শেষ বা মেয়াদোত্তীর্ণ", "done or expired")}</span>`}</div>`;
  }));
  return page(`
<h1>${t("বন্ধুকে বট পাঠান", "Send a bot to someone")}</h1>
<p class="mut">${t("আপনার বটের সব কমান্ড ও কোডের একটা কপি নিয়ে গোপন লিংক বানানো হয়। লিংকটা বন্ধুকে পাঠান। সে লগইন করে নিজের বটে নিয়ে নেবে।", "A copy of all commands and code of your bot is saved behind a secret link. Send the link to your friend. They log in and import it into their own bot.")}</p>
${err(o.error)}
${o.link ? `<div class="good"><p><b>${t("লিংক তৈরি হয়েছে। এটা শুধু এখানেই দেখা যাবে:", "Link created. It is shown only here:")}</b></p>
<div class="link"><code id="u">${esc(o.link)}</code><button type="button" id="copy"><span class="idle">${t("কপি", "Copy")}</span><span class="ok">✓</span></button></div>
<p class="mut">${t("৭ দিন চলবে এবং একজনই নিতে পারবে। যার কাছে লিংক আছে সে-ই কোড পাবে, তাই বিশ্বস্ত কাউকে পাঠান।", "Valid for 7 days and one person can claim it. Anyone with the link gets the code, so send it only to someone you trust.")}</p></div>` : ""}
${opts ? `<form method="post" action="/transfer/send">
<label class="lbl" for="s">${t("কোন বট", "Which bot")}</label><select id="s" name="src">${opts}</select>
<label class="lbl" for="n">${t("বার্তা (ইচ্ছা)", "Note (optional)")}</label><input class="in" id="n" name="note" maxlength="200">
<div class="note"><p>${t("সতর্কতা: কোডের ভেতরে কোনো গোপন key বা টোকেন লেখা থাকলে প্রাপকও তা দেখতে পাবে। পাঠানোর আগে দেখে নিন।", "Warning: if the code contains secret keys or tokens, the receiver will see them too. Check before sending.")}</p></div>
<button class="cta" type="submit">${t("লিংক বানান", "Create link")}</button></form>` : `<p class="mut">${t("আগে ড্যাশবোর্ডে অ্যাকাউন্ট যুক্ত করুন।", "Add an account in the dashboard first.")}</p>`}
${rows.length ? `<h2>${t("আপনার পাঠানো", "Sent by you")}</h2><div class="acc">${rows.join("")}</div>` : ""}`, o.error ? 400 : 200, { user });
}

async function claimPage(env, user, code, o = {}) {
  const rec = code ? await env.KV.get("tr:" + (await sha(code)), "json") : null;
  if (!rec) return page(`<h1>${t("লিংক কাজ করছে না", "Link not valid")}</h1><p class="mut">${t("লিংকটা মেয়াদোত্তীর্ণ, ব্যবহৃত বা বাতিল। পাঠানো ব্যক্তিকে নতুন লিংক দিতে বলুন।", "The link is expired, already used or cancelled. Ask the sender for a new one.")}</p>`, 404, { user });
  if (rec.claimer && rec.claimer !== user.uid) return page(`<h1>${t("লিংক কাজ করছে না", "Link not valid")}</h1><p class="mut">${t("এই লিংক অন্য কেউ নিয়ে নিয়েছে।", "Someone else has already claimed this link.")}</p>`, 403, { user });
  const lists = await botLists(env, await getAccounts(env, user.uid));
  const opts = lists.flatMap(({ a, bots }) => bots.map((b) => `<option value="${esc(a.id)}:${esc(b.id)}">${esc(a.label)} - ${esc(b.name || "bot")} (#${esc(b.id)})</option>`)).join("");
  const r = o.result;
  const res = r ? `<div class="good"><p>${t("যোগ হয়েছে", "Added")}: <b>${r.created.length}</b> · ${t("আগে থেকেই ছিল", "already there")}: <b>${r.already_existed}</b> · ${t("ব্যর্থ", "failed")}: <b>${r.failed.length}</b></p>
${r.failed.map((f) => `<p class="mut">${esc(f.command)}: ${esc(f.error)}</p>`).join("")}
${r.remaining ? `<p>${t("আরও", "More")} <b>${r.remaining}</b> ${t("বাকি আছে, আবার চাপুন।", "remaining, press again.")}</p>` : ""}</div>` : "";
  return page(`
<h1>${t("একটি বট এসেছে", "A bot is waiting for you")}</h1>
<p class="mut">${t("প্রেরক", "From")}: <b>${esc(rec.from)}</b><br>${t("বট", "Bot")}: <b>${esc(rec.bot)}</b> · ${rec.commands.length} ${t("কমান্ড", "commands")}</p>
${rec.note ? `<div class="note"><p>${esc(rec.note)}</p></div>` : ""}
<p class="mut"><small>${rec.commands.slice(0, 40).map((c) => esc(c.command)).join(", ")}${rec.commands.length > 40 ? " ..." : ""}</small></p>
${err(o.error)}${res}
${opts ? `<form method="post" action="/claim">${hidden({ c: code })}
<label class="lbl" for="d">${t("কোন বটে নেবেন", "Import into which bot")}</label><select id="d" name="to">${opts}</select>
<p class="mut"><small>${t("একই নামের কমান্ড থাকলে সেটা বাদ যায়, কিছু মুছে বা বদলে যায় না।", "Commands with the same name are skipped, nothing is overwritten or deleted.")}</small></p>
<button class="cta" type="submit">${t("গ্রহণ করুন", "Accept")}</button></form>` : `<div class="err">${t("আগে ড্যাশবোর্ডে আপনার Bots.Business অ্যাকাউন্ট যুক্ত করুন, তারপর এই লিংক আবার খুলুন।", "Link your Bots.Business account in the dashboard first, then open this link again.")}</div><div class="row"><a class="btn1" href="/dashboard?next=${encodeURIComponent("/claim?c=" + code)}">${t("অ্যাকাউন্ট যুক্ত করুন", "Link an account")}</a></div>`}`, o.error ? 400 : 200, { user });
}

// ---------- OAuth ----------
const okRedirect = (u) => { try { const x = new URL(u); return x.protocol === "https:" || x.hostname === "localhost" || x.hostname === "127.0.0.1"; } catch { return false; } };

async function checkAuthParams(env, p) {
  const c = await env.KV.get("c:" + p.client_id, "json");
  if (!c || !c.redirect_uris.includes(p.redirect_uri)) return "Invalid client or redirect_uri";
  if (!p.code_challenge) return "Missing code_challenge";
  return null;
}

async function issue(env, uid, clientId) {
  const at = rand(), rt = rand();
  await env.KV.put("at:" + (await sha(at)), JSON.stringify({ uid }), { expirationTtl: 3600 });
  await env.KV.put("rt:" + (await sha(rt)), JSON.stringify({ uid, client_id: clientId }), { expirationTtl: 60 * 60 * 24 * 90 });
  return json({ access_token: at, token_type: "Bearer", expires_in: 3600, refresh_token: rt });
}

function consentPage(user, accounts, params) {
  return page(`
${wire}
<h1>${t("Claude-কে অনুমতি দিন", "Let Claude in")}</h1>
<p class="mut">${t("অনুমতি দিলে Claude আপনার যুক্ত করা Bots.Business অ্যাকাউন্টে বটের কমান্ড দেখতে ও বদলাতে এবং বট চালু-বন্ধ করতে পারবে।", "Claude will be able to read and change bot commands and start or stop bots in the Bots.Business accounts you linked.")}</p>
<p class="lbl">${esc(user.email)}</p>
${accounts.length
  ? `<ul class="can">${accounts.map((a) => `<li>${esc(a.label)}</li>`).join("")}</ul>
<form method="post" action="/authorize">${hidden(params)}<button class="cta" type="submit">${t("অনুমতি দিন", "Allow access")}</button></form>`
  : `<div class="err">${t("এখনো কোনো Bots.Business অ্যাকাউন্ট যুক্ত নেই।", "No Bots.Business account is linked yet.")}</div>
<div class="row"><a class="btn1" href="/dashboard?next=${encodeURIComponent("/authorize?" + new URLSearchParams({ ...params, response_type: "code", code_challenge_method: "S256" }))}">${t("অ্যাকাউন্ট যুক্ত করুন", "Link an account")}</a></div>`}`, 200, { user });
}

async function oauth(request, env, origin, p, user) {
  if (p === "/register-client" || (p === "/register" && request.method === "POST" && (request.headers.get("content-type") || "").includes("json"))) {
    let b; try { b = await request.json(); } catch { return json({ error: "invalid_client_metadata" }, 400); }
    const uris = Array.isArray(b.redirect_uris) ? b.redirect_uris.slice(0, 10) : [];
    if (!uris.length || !uris.every(okRedirect)) return json({ error: "invalid_redirect_uri" }, 400);
    const client_id = rand(16);
    await env.KV.put("c:" + client_id, JSON.stringify({ redirect_uris: uris }), { expirationTtl: 60 * 60 * 24 * 365 });
    return json({ client_id, redirect_uris: uris, client_name: String(b.client_name || "client").slice(0, 80), token_endpoint_auth_method: "none", grant_types: ["authorization_code", "refresh_token"], response_types: ["code"] }, 201);
  }

  if (p === "/authorize") {
    const post = request.method === "POST";
    if (post && !sameOrigin(request, origin)) return new Response("Forbidden", { status: 403 });
    const q = post ? Object.fromEntries(await request.formData()) : Object.fromEntries(new URL(request.url).searchParams);
    const params = { client_id: q.client_id, redirect_uri: q.redirect_uri, state: q.state || "", code_challenge: q.code_challenge };
    if (!post && (q.response_type !== "code" || q.code_challenge_method !== "S256")) return page("<h1>Error</h1><p>Unsupported request.</p>", 400);
    const bad = await checkAuthParams(env, params);
    if (bad) return page(`<h1>Error</h1><p>${esc(bad)}</p>`, 400);
    if (!user) { const u = new URL(request.url); return go("/login?next=" + encodeURIComponent(u.pathname + u.search)); }
    const accounts = await getAccounts(env, user.uid);
    if (!post) return consentPage(user, accounts, params);
    if (!accounts.length) return consentPage(user, accounts, params);
    const code = rand();
    await env.KV.put("code:" + (await sha(code)), JSON.stringify({ uid: user.uid, client_id: params.client_id, redirect_uri: params.redirect_uri, challenge: params.code_challenge }), { expirationTtl: 600 });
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
      return issue(env, rec.uid, rec.client_id);
    }
    if (f.grant_type === "refresh_token") {
      const key = "rt:" + (await sha(String(f.refresh_token || "")));
      const rec = await env.KV.get(key, "json");
      if (!rec || (f.client_id && rec.client_id !== f.client_id)) return json({ error: "invalid_grant" }, 400);
      await env.KV.delete(key);
      return issue(env, rec.uid, rec.client_id);
    }
    return json({ error: "unsupported_grant_type" }, 400);
  }
  return null;
}

// ---------- Website routes ----------
async function site(request, env, origin, p, user) {
  const post = request.method === "POST";
  if (post && !sameOrigin(request, origin)) return new Response("Forbidden", { status: 403 });
  const url = new URL(request.url);
  const form = post ? Object.fromEntries(await request.formData()) : {};
  const ip = request.headers.get("CF-Connecting-IP") || "";

  if (p === "/register" || p === "/login") {
    const kind = p.slice(1);
    const next = safeNext(form.next || url.searchParams.get("next"));
    if (!post) return user ? go(next) : authPage(kind, { next });
    const email = String(form.email || "").trim().toLowerCase();
    const pw = String(form.password || "");
    if (await limited(env, ip + "|" + email)) return authPage(kind, { next, email, error: t("অনেকবার চেষ্টা হয়েছে। ১৫ মিনিট পর আবার চেষ্টা করুন।", "Too many attempts. Try again in 15 minutes.") }, 429);
    const ek = "user:" + (await sha(email));
    const existing = await env.KV.get(ek, "json");
    if (kind === "register") {
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || email.length > 120) return authPage(kind, { next, email, error: t("ইমেইল ঠিক নয়।", "That email does not look right.") }, 400);
      if (pw.length < 8 || pw.length > 200) return authPage(kind, { next, email, error: t("পাসওয়ার্ড কমপক্ষে ৮ অক্ষরের হতে হবে।", "Password must be at least 8 characters.") }, 400);
      if (existing) return authPage(kind, { next, email, error: t("এই ইমেইল আগে থেকেই আছে। লগইন করুন।", "This email is already registered. Please log in.") }, 400);
      const uid = rand(12), salt = crypto.getRandomValues(new Uint8Array(16));
      await env.KV.put(ek, JSON.stringify({ uid, email, salt: b64(salt), hash: await hashPw(pw, salt) }));
      await env.KV.put("uid:" + uid, JSON.stringify({ email }));
      return go(next, { "Set-Cookie": await startSession(env, uid) });
    }
    const ok = existing && same(await hashPw(pw, unb64(existing.salt)), existing.hash);
    if (!ok) return authPage(kind, { next, email, error: t("ইমেইল বা পাসওয়ার্ড ঠিক নয়।", "Wrong email or password.") }, 400);
    return go(next, { "Set-Cookie": await startSession(env, existing.uid) });
  }

  if (p === "/logout" && post) {
    const sid = cookiesOf(request).sid;
    if (sid) await env.KV.delete("s:" + (await sha(sid)));
    return go("/", { "Set-Cookie": "sid=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0" });
  }

  if (!user) return go("/login?next=" + encodeURIComponent(url.pathname + url.search));

  if (p === "/dashboard" && !post) return dashboard(env, origin, user, { next: url.searchParams.get("next") || "" });

  if (p === "/accounts/add" && post) {
    const accounts = await getAccounts(env, user.uid);
    if (accounts.length >= MAX_ACC) return dashboard(env, origin, user, {}, t("সর্বোচ্চ ৫টি অ্যাকাউন্ট।", "Maximum 5 accounts."));
    const key = String(form.api_key || "").trim();
    if (!(await validKey(key))) return dashboard(env, origin, user, { next: form.next }, t("API key ঠিক নয়। Bots.Business থেকে আবার কপি করুন।", "That API key was not accepted. Copy it again from Bots.Business."));
    const label = String(form.label || "").trim().slice(0, 30) || `Account ${accounts.length + 1}`;
    if (accounts.some((a) => a.label.toLowerCase() === label.toLowerCase())) return dashboard(env, origin, user, { next: form.next }, t("এই নামে আগে থেকেই অ্যাকাউন্ট আছে।", "An account with this name already exists."));
    accounts.push({ id: rand(6), label, k: await seal(env, key) });
    await putAccounts(env, user.uid, accounts);
    return go(form.next ? safeNext(form.next) : "/dashboard");
  }

  if (p === "/accounts/remove" && post) {
    const accounts = (await getAccounts(env, user.uid)).filter((a) => a.id !== form.id);
    await putAccounts(env, user.uid, accounts);
    return go("/dashboard");
  }


  if (p === "/transfer" && !post) return transferPage(env, user);
  if (p === "/transfer/send" && post) {
    const [aid, bid] = String(form.src || "").split(":");
    const A = (await getAccounts(env, user.uid)).find((a) => a.id === aid);
    const fail = (m) => transferPage(env, user, { error: m });
    if (!A) return fail(t("অ্যাকাউন্ট পাওয়া যায়নি।", "Account not found."));
    const outs = ((await env.KV.get("out:" + user.uid, "json")) || []).filter((x) => Date.now() - x.t < TR_TTL * 1000);
    if (outs.length >= 20) return fail(t("অনেক লিংক জমে আছে। আগেরগুলো বাতিল করুন।", "Too many links. Cancel some first."));
    let name, cmds;
    try {
      const key = await unseal(env, A.k);
      const bot = asArray(await bbJson(key, "GET", "/bots")).find((x) => String(x.id) === String(bid));
      if (!bot) return fail(t("বট পাওয়া যায়নি।", "Bot not found."));
      name = bot.name || "#" + bid;
      cmds = await snapshotCommands(key, bid);
    } catch (e) {
      return fail(e.message === "TOOMANY" ? t("কমান্ড অনেক বেশি, একবারে পাঠানো যাচ্ছে না।", "Too many commands to send at once.") : esc(e.message));
    }
    if (!cmds.length) return fail(t("বটে কোনো কমান্ড নেই।", "This bot has no commands."));
    const payload = JSON.stringify({ from: user.email, bot: name, note: String(form.note || "").slice(0, 200), commands: cmds, claimer: null });
    if (payload.length > 1500000) return fail(t("কোড অনেক বড়।", "The code is too large."));
    const code = rand(18), h = await sha(code);
    await env.KV.put("tr:" + h, payload, { expirationTtl: TR_TTL });
    outs.push({ h, bot: name, n: cmds.length, t: Date.now() });
    await env.KV.put("out:" + user.uid, JSON.stringify(outs));
    return transferPage(env, user, { link: `${origin}/claim?c=${code}` });
  }
  if (p === "/transfer/cancel" && post) {
    const outs = (await env.KV.get("out:" + user.uid, "json")) || [];
    if (outs.some((x) => x.h === form.h)) { await env.KV.delete("tr:" + form.h); await env.KV.put("out:" + user.uid, JSON.stringify(outs.filter((x) => x.h !== form.h))); }
    return go("/transfer");
  }
  if (p === "/claim") {
    const code = String(post ? form.c : url.searchParams.get("c") || "");
    if (!post) return claimPage(env, user, code);
    const h = await sha(code), rec = await env.KV.get("tr:" + h, "json");
    if (!rec || (rec.claimer && rec.claimer !== user.uid)) return claimPage(env, user, code);
    const [aid, bid] = String(form.to || "").split(":");
    try {
      const B = pickAccount(await getAccounts(env, user.uid), aid);
      if (!rec.claimer) { rec.claimer = user.uid; await env.KV.put("tr:" + h, JSON.stringify(rec), { expirationTtl: TR_TTL }); }
      const result = await applyCommands(await unseal(env, B.k), bid, rec.commands, async (c) => c);
      if (result.remaining || result.failed.length) return claimPage(env, user, code, { result });
      await env.KV.delete("tr:" + h);
      return page(`<h1>${t("সম্পন্ন", "Done")}</h1><div class="good"><p>${t("যোগ হয়েছে", "Added")}: <b>${result.created.length}</b> · ${t("আগে থেকেই ছিল", "already there")}: <b>${result.already_existed}</b></p></div><div class="row"><a class="btn1" href="/dashboard">${t("ড্যাশবোর্ড", "Dashboard")}</a></div>`, 200, { user });
    } catch (e) {
      return claimPage(env, user, code, { error: esc(e.message) });
    }
  }

  if (p === "/copy") {
    if (!post) return copyPage(env, user);
    const [fa, fb] = String(form.from || "").split(":"), [ta, tb] = String(form.to || "").split(":");
    try {
      const result = await copyCommands(env, await getAccounts(env, user.uid), { from_account: fa, from_bot_id: fb, to_account: ta, to_bot_id: tb });
      return copyPage(env, user, result);
    } catch (e) {
      return copyPage(env, user, null, esc(e.message));
    }
  }
  return null;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = url.origin, p = url.pathname;
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });

    // optional personal mode (your own key, secret path)
    if (env.MCP_SECRET && env.BB_API_KEY && env.ENC_KEY && p === `/${env.MCP_SECRET}`)
      return request.method === "POST" ? rpc(request, env, [{ id: "me", label: "me", k: await seal(env, env.BB_API_KEY) }]) : new Response(null, { status: 405 });

    if (p.startsWith("/.well-known/oauth-protected-resource"))
      return json({ resource: `${origin}/mcp`, authorization_servers: [origin], bearer_methods_supported: ["header"] });
    if (p.startsWith("/.well-known/oauth-authorization-server"))
      return json({ issuer: origin, authorization_endpoint: `${origin}/authorize`, token_endpoint: `${origin}/token`, registration_endpoint: `${origin}/register`, response_types_supported: ["code"], grant_types_supported: ["authorization_code", "refresh_token"], code_challenge_methods_supported: ["S256"], token_endpoint_auth_methods_supported: ["none"] });

    if (!env.KV || !env.ENC_KEY) return json({ error: "server_not_configured: add KV binding and ENC_KEY secret" }, 500);
    if (p === "/mcp") return mcp(request, env, origin);
    const user = await sessionUser(request, env);
    if (p === "/") return home(origin, user);
    const r = (await oauth(request, env, origin, p, user)) || (await site(request, env, origin, p, user));
    return r || new Response("Not found", { status: 404 });
  },
};
