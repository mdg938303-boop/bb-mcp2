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
:focus-visible{outline:3px solid var(--acc);outline-offset:2px}
@media(prefers-reduced-motion:reduce){.line,.go .line{animation:none}}`;

const SCRIPT = `document.querySelectorAll('[data-set]').forEach(b=>b.onclick=()=>{document.documentElement.dataset.l=b.dataset.set;document.documentElement.lang=b.dataset.set});
const c=document.getElementById('copy');if(c)c.onclick=()=>{navigator.clipboard.writeText(document.getElementById('u').textContent);c.classList.add('done');setTimeout(()=>c.classList.remove('done'),1800)};
const s=document.getElementById('show');if(s)s.onclick=()=>{const i=document.getElementById('k');i.type=i.type==='password'?'text':'password';s.classList.toggle('done')};
const f=document.querySelector('form');if(f)f.onsubmit=()=>document.querySelector('.wire').classList.add('go');`;

const FONTS = "https://fonts.googleapis.com/css2?family=Baloo+Da+2:wght@600;700&family=Hind+Siliguri:wght@400;600&display=swap";

const page = (body, status = 200) =>
  new Response(`<!doctype html><html lang="bn" data-l="bn"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>Bots.Business + Claude</title><link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link rel="stylesheet" href="${FONTS}"><style>${CSS}</style></head><body><main><div class="top"><span class="brand">Bots.Business + Claude</span><div class="lang"><button type="button" data-set="bn">বাংলা</button><button type="button" data-set="en">EN</button></div></div>${body}</main><script>${SCRIPT}</script></body></html>`,
    { status, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer" } });

const wire = `<div class="wire" aria-hidden="true"><span class="node">Bots.Business</span><i class="line"></i><span class="node c">Claude</span></div>`;

const home = (origin) => page(`
${wire}
<h1>${t("Claude দিয়ে আপনার বট চালান", "Run your bots with Claude")}</h1>
<p class="mut">${t("Claude-কে আপনার Bots.Business অ্যাকাউন্টের সাথে যুক্ত করুন। কী চান বলুন, কমান্ড আর কোড Claude বসিয়ে দেবে।", "Connect Claude to your Bots.Business account. Say what you want and Claude writes and installs the commands.")}</p>

<p class="lbl">${t("Claude-এ এই লিংক যোগ করুন", "Add this link in Claude")}</p>
<div class="link"><code id="u">${esc(origin)}/mcp</code><button type="button" id="copy"><span class="idle">${t("কপি", "Copy")}</span><span class="ok">✓</span></button></div>

<h2>${t("এভাবে কাজ করে", "How it feels")}</h2>
<p class="mut">${t("উদাহরণ: আপনি আইডিয়া বলেন, বাকিটা Claude করে।", "Example: you share the idea, Claude does the rest.")}</p>
<div class="chat">
<div class="msg me">${t("আমার রেফারেল বটে দিনে একবার ১০ কয়েন বোনাসের কমান্ড যোগ করো।", "Add a command to my referral bot that gives 10 coins once a day.")}</div>
<div class="msg ai">${t("পুরোনো কোড পড়ে নিলাম। /bonus নামে নতুন কমান্ড বানাব, দিনে একবারের সীমা থাকবে। বসিয়ে দেব?", "I read the existing code. I will add a /bonus command limited to once a day. Shall I install it?")}</div>
<div class="msg me">${t("হ্যাঁ", "Yes")}</div>
<div class="msg ai">${t("কমান্ড বসানো হয়েছে। বট চালু আছে, error log-ও ফাঁকা।", "The command is installed. The bot is running and the error log is empty.")}</div>
</div>

<h2>${t("তিন ধাপে সংযোগ", "Connect in three steps")}</h2>
<ol class="steps">
<li>${t("claude.ai-তে <b>Settings</b> থেকে <b>Connectors</b> খুলে <b>Add custom connector</b> চাপুন।", "On claude.ai open <b>Settings</b>, then <b>Connectors</b>, and press <b>Add custom connector</b>.")}</li>
<li>${t("উপরের লিংক বসিয়ে <b>Add</b> চাপুন, তারপর <b>Connect</b> চাপুন।", "Paste the link above and press <b>Add</b>, then press <b>Connect</b>.")}</li>
<li>${t("এই সাইটে আপনার Bots.Business API key দিয়ে অনুমতি দিন। সংযোগ শেষ।", "On this site, enter your Bots.Business API key and allow access. You are connected.")}</li>
</ol>

<h2>${t("Claude যা করতে পারবে", "What Claude can do")}</h2>
<ul class="can">
<li>${t("কমান্ড বানানো ও এডিট করা", "Create and edit commands")}</li>
<li>${t("error log দেখে ভুল ঠিক করা", "Read error logs and fix bugs")}</li>
<li>${t("বট চালু ও বন্ধ করা", "Start and stop bots")}</li>
<li>${t("নতুন বট তৈরি, আর আপনার অনুমতি নিয়ে কমান্ড মুছা", "Create bots, and delete commands only after you confirm")}</li>
</ul>

<h2>${t("আপনার key কীভাবে সুরক্ষিত থাকে", "How your key is handled")}</h2>
<div class="note">
<p>${t("API key এনক্রিপ্ট করে রাখা হয় এবং শুধু আপনার হয়ে Bots.Business-এ অনুরোধ পাঠাতে ব্যবহার হয়। এটা কারও সাথে শেয়ার করা হয় না, আর Claude-এর চ্যাটেও দেখা যায় না।", "Your API key is stored encrypted and used only to send requests to Bots.Business on your behalf. It is never shared and never appears in the Claude chat.")}</p>
<p>${t("সংযোগ বন্ধ করতে Claude থেকে কানেক্টর মুছুন, তারপর Bots.Business-এ key বদলে নিন।", "To end access, remove the connector in Claude, then regenerate your key in Bots.Business.")}</p>
</div>

<h2>${t("সাধারণ প্রশ্ন", "Questions")}</h2>
<details><summary>${t("Claude-এর কোন প্ল্যান লাগবে?", "Which Claude plan do I need?")}</summary><p>${t("আপনার অ্যাকাউন্টে custom connector যোগ করার সুবিধা থাকতে হবে। আছে কিনা দেখতে Claude-এর Settings > Connectors খুলুন।", "Your account needs the option to add a custom connector. Open Settings > Connectors in Claude to check.")}</p></details>
<details><summary>${t("API key কোথায় পাব?", "Where do I find my API key?")}</summary><p>${t("আপনার Bots.Business অ্যাকাউন্টের API key অংশে।", "In the API key section of your Bots.Business account.")}</p></details>
<details><summary>${t("Claude কি ভুল করে আমার বট নষ্ট করতে পারে?", "Can Claude break my bot by mistake?")}</summary><p>${t("Claude কমান্ড বদলানোর আগে পুরোনো কোড পড়ে এবং মুছার আগে আপনার অনুমতি চায়। তবু দরকারি বটের কোডের একটা কপি আলাদা রেখে দেবেন।", "Claude reads the existing code before changing a command and asks before deleting one. Still, keep a separate copy of the code of any important bot.")}</p></details>
<details><summary>${t("ফোনে ব্যবহার করা যায়?", "Does it work on a phone?")}</summary><p>${t("হ্যাঁ। ব্রাউজারে claude.ai থেকে কানেক্টরটা যোগ করুন, তারপর অ্যাপে ব্যবহার করুন।", "Yes. Add the connector from claude.ai in a browser, then use it in the app.")}</p></details>
<details><summary>${t("কীভাবে বন্ধ করব?", "How do I turn it off?")}</summary><p>${t("Claude থেকে কানেক্টর মুছুন, তারপর Bots.Business-এ key বদলে নিন।", "Remove the connector in Claude, then regenerate your key in Bots.Business.")}</p></details>

<p class="foot">${t("এটা একটি স্বাধীন প্রকল্প। Bots.Business বা Anthropic-এর অফিসিয়াল সেবা নয়।", "This is an independent project. It is not an official service of Bots.Business or Anthropic.")}</p>`);

function authPage(p, error) {
  const hid = ["client_id", "redirect_uri", "state", "code_challenge"].map((k) => `<input type="hidden" name="${k}" value="${esc(p[k])}">`).join("");
  return page(`
${wire}
<h1>${t("Claude-কে অনুমতি দিন", "Let Claude in")}</h1>
<p class="mut">${t("অনুমতি দিলে Claude আপনার বটের কমান্ড দেখতে ও বদলাতে পারবে এবং বট চালু-বন্ধ করতে পারবে।", "Claude will be able to read and change your bot commands and start or stop your bots.")}</p>
${error ? `<div class="err" role="alert">${error}</div>` : ""}
<form method="post">${hid}
<label class="lbl" for="k">Bots.Business API key</label>
<div class="field"><input id="k" name="api_key" type="password" autocomplete="off" autocapitalize="off" spellcheck="false" required><button type="button" id="show"><span class="idle">${t("দেখান", "Show")}</span><span class="ok">${t("লুকান", "Hide")}</span></button></div>
<p class="mut"><small>${t("Bots.Business-এ আপনার অ্যাকাউন্ট থেকে key কপি করে এখানে বসান।", "Copy the key from your Bots.Business account and paste it here.")}</small></p>
<button class="cta" type="submit">${t("অনুমতি দিন", "Allow access")}</button>
</form>
<div class="note"><p>${t("key এনক্রিপ্ট করে রাখা হয়। Bots.Business-এ key বদলে ফেললে এই অনুমতি সঙ্গে সঙ্গে বাতিল হয়ে যায়।", "Your key is stored encrypted. Regenerating it in Bots.Business cancels this access immediately.")}</p></div>`, error ? 400 : 200);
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
    if (!valid) return authPage(params, t("API key ঠিক নয়। Bots.Business থেকে key আবার কপি করে চেষ্টা করুন।", "That API key was not accepted. Copy it again from Bots.Business and retry."));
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
