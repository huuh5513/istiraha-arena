"use strict";
// سيرفر ألعاب الاستراحة: العميل يسجّل حساب، ثم يدخل كود الشراء مرة وحدة فيتفعّل حسابه.
// الكود يُستخدم مرة وحدة فقط ولا يشتغل مع حساب ثاني. بدون أي مكتبات خارجية. يحتاج Node 18 أو أحدث.
const http = require("http"), fs = require("fs"), path = require("path"), crypto = require("crypto");

const PORT = process.env.PORT || 3000;
const DATA = process.env.DATA_DIR || path.join(__dirname, "data");
const ADMIN_KEY = process.env.ADMIN_KEY || "";
const GOOGLE_ID = process.env.GOOGLE_CLIENT_ID || ""; // اختياري: يفعّل الدخول بقوقل
const TOKENINFO = process.env.GOOGLE_TOKENINFO_URL || "https://oauth2.googleapis.com/tokeninfo";
const PROD = process.env.NODE_ENV === "production";
const MAX_DEVICES = 3; // أقصى عدد أجهزة مسجّلة بالدخول لنفس الحساب
const PUB = __dirname;

fs.mkdirSync(DATA, { recursive: true });
const F = { codes: path.join(DATA, "codes.json"), accounts: path.join(DATA, "accounts.json") };
const load = f => fs.existsSync(f) ? JSON.parse(fs.readFileSync(f, "utf8")) : [];
// أول تشغيل: لو ما في أكواد محفوظة، ننسخ الأكواد الجاهزة من مجلد seed
const SEED = path.join(__dirname, "codes.txt");
const seedCodes = () => fs.existsSync(SEED) ? fs.readFileSync(SEED, "utf8").split(/\s+/).filter(Boolean).map(c => ({ code: c, note: "الدفعة الأولى", created: new Date().toISOString(), usedAt: null, revoked: false })) : [];
if (!fs.existsSync(F.codes)) fs.writeFileSync(F.codes, JSON.stringify(seedCodes()));
let codes = load(F.codes), accounts = load(F.accounts);
let stats = fs.existsSync(path.join(DATA, "stats.json")) ? JSON.parse(fs.readFileSync(path.join(DATA, "stats.json"), "utf8")) : { days: {} };
const write = (f, v) => { fs.writeFileSync(f + ".tmp", JSON.stringify(v, null, 1)); fs.renameSync(f + ".tmp", f); };
// تخزين دائم اختياري في Supabase (جدول kv: key text primary key, value jsonb)
const SB_KEY = process.env.SUPABASE_KEY || "", SB_URL = SB_KEY ? (process.env.SUPABASE_URL || "").replace(/\/$/, "") : "";
if (!SB_URL) console.warn("WARNING: SUPABASE_KEY not set - using temporary local storage");
const sbH = { apikey: SB_KEY, Authorization: "Bearer " + SB_KEY, "Content-Type": "application/json" };
async function sbLoad() {
  const r = await fetch(SB_URL + "/rest/v1/kv?select=key,value", { headers: sbH });
  if (!r.ok) throw new Error("Supabase load failed " + r.status);
  const o = {}; for (const row of await r.json()) o[row.key] = row.value; return o;
}
let sbBusy = false, sbDirty = false;
async function sbPush() {
  if (sbBusy) { sbDirty = true; return; }
  sbBusy = true;
  try {
    do {
      sbDirty = false;
      const r = await fetch(SB_URL + "/rest/v1/kv?on_conflict=key", { method: "POST", headers: { ...sbH, Prefer: "resolution=merge-duplicates" }, body: JSON.stringify([{ key: "codes", value: codes }, { key: "accounts", value: accounts }, { key: "stats", value: stats }]) });
      if (!r.ok) console.error("Supabase save failed", r.status, await r.text());
    } while (sbDirty);
  } catch (e) { console.error("Supabase save error", e.message); }
  sbBusy = false;
}
const save = () => { if (SB_URL) sbPush(); else { write(F.codes, codes); write(F.accounts, accounts); } };
async function init() {
  if (!SB_URL) return;
  const o = await sbLoad();
  if (o.stats) stats = o.stats;
  if (o.codes) { codes = o.codes; accounts = o.accounts || []; }
  else { codes = seedCodes(); accounts = []; await sbPush(); }
  console.log("Supabase: codes=" + codes.length + " accounts=" + accounts.length);
}

const sha = s => crypto.createHash("sha256").update(s).digest("hex");
const norm = s => String(s || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
const ALPH = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // 32 حرفًا بدون الحروف المتشابهة
const newCode = () => { let c = ""; for (const b of crypto.randomBytes(12)) c += ALPH[b % 32]; return c; };
const fmt = c => c.match(/.{1,4}/g).join("-");
const page = f => fs.readFileSync(path.join(PUB, f));
const ADS = /^ca-pub-\d{10,20}$/.test(process.env.ADSENSE_CLIENT || "") ? process.env.ADSENSE_CLIENT : "";
const adPage = f => { let b = page(f); if (GA_ID) b = Buffer.from(b.toString().replace("</head>", '<script async src="https://www.googletagmanager.com/gtag/js?id=' + GA_ID + '"></script><script>window.dataLayer=window.dataLayer||[];function gtag(){dataLayer.push(arguments)}gtag("js",new Date());gtag("config","' + GA_ID + '")</script></head>')); return ADS ? Buffer.from(b.toString().replace("</head>", '<script async src="https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=' + ADS + '" crossorigin="anonymous"></script></head>')) : b; };
const hashPass = (p, salt) => crypto.scryptSync(p, salt, 32).toString("hex");
const userKey = u => String(u || "").trim().toLowerCase();

const hits = new Map(); // حماية من التخمين
function limited(key, max, ms) {
  const now = Date.now(), a = (hits.get(key) || []).filter(t => now - t < ms);
  a.push(now); hits.set(key, a); return a.length > max;
}
setInterval(() => { const now = Date.now(); for (const [k, a] of hits) if (!a.some(t => now - t < 3600e3)) hits.delete(k); }, 600e3).unref();

const ipOf = req => (req.headers["x-forwarded-for"] || "").split(",")[0].trim() || req.socket.remoteAddress || "?";
const cookieOf = (req, n) => { const m = (req.headers.cookie || "").split(/;\s*/).find(x => x.startsWith(n + "=")); return m ? m.slice(n.length + 1) : ""; };
const sessionOf = req => { const t = cookieOf(req, "rg"); if (!t) return null; const h = sha(t); return accounts.find(a => a.sessions.includes(h)) || null; };
const isActive = a => { const c = a && a.code && codes.find(x => x.code === a.code); return !!c && !c.revoked; };

function newSession(acc) {
  const token = crypto.randomBytes(32).toString("hex");
  acc.sessions.push(sha(token)); acc.sessions = acc.sessions.slice(-MAX_DEVICES); save();
  return `rg=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${365 * 86400}${PROD ? "; Secure" : ""}`;
}
function send(res, status, body, type = "application/json; charset=utf-8", extra = {}) {
  res.writeHead(status, { "Content-Type": type, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...extra });
  res.end(typeof body === "string" || Buffer.isBuffer(body) ? body : JSON.stringify(body));
}
const json = (res, s, o, extra) => send(res, s, o, undefined, extra);
function readBody(req) {
  return new Promise((ok, no) => {
    let d = ""; req.on("data", c => { d += c; if (d.length > 20000) { no(new Error("big")); req.destroy(); } });
    req.on("end", () => { try { ok(d ? JSON.parse(d) : {}); } catch (e) { no(e); } });
  });
}
const adminOk = req => {
  if (!ADMIN_KEY) return false;
  return crypto.timingSafeEqual(Buffer.from(sha(String(req.headers["x-admin-key"] || ""))), Buffer.from(sha(ADMIN_KEY)));
};
const codeView = c => ({ code: fmt(c.code), note: c.note, created: c.created, usedBy: (accounts.find(a => a.code === c.code) || {}).user || null, usedAt: c.usedAt || null, revoked: !!c.revoked });


// عدّاد زوّار بسيط بدون كوكيز: يحسب مشاهدات الصفحات وعدد الزوّار المختلفين في اليوم (بصمة مجهولة تتغيّر كل يوم)
const GA_ID = /^G-[A-Z0-9]{6,14}$/.test(process.env.GA_ID || "") ? process.env.GA_ID : "";
const dayKey = () => new Date(Date.now() + 3 * 3600e3).toISOString().slice(0, 10);
let statsTimer = null;
function countVisit(req, url, ip) {
  const ua = String(req.headers["user-agent"] || "");
  if (/bot|crawl|spider|slurp|uptime|monitor|render|curl|wget|headless/i.test(ua)) return;
  const d = dayKey(), day = stats.days[d] || (stats.days[d] = { views: 0, visitors: [], paths: {} });
  day.views++; day.paths[url] = (day.paths[url] || 0) + 1;
  const h = sha(d + ip + ua).slice(0, 12);
  if (!day.visitors.includes(h)) day.visitors.push(h);
  if (!statsTimer) statsTimer = setTimeout(() => { statsTimer = null; try { if (SB_URL) sbPush(); else write(path.join(DATA, "stats.json"), stats); } catch (e) {} }, 15000);
}
const statsPage = () => {
  const ds = Object.keys(stats.days).sort().reverse().slice(0, 30);
  const tot = ds.reduce((a, d) => a + stats.days[d].visitors.length, 0), views = ds.reduce((a, d) => a + stats.days[d].views, 0);
  const rows = ds.map(d => { const x = stats.days[d]; return "<tr><td>" + d + "</td><td>" + x.visitors.length + "</td><td>" + x.views + "</td><td>" + Object.entries(x.paths).map(([p, n]) => p + " (" + n + ")").join(" ، ") + "</td></tr>"; }).join("");
  return '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>إحصائيات</title><body style="font-family:system-ui;background:#10131c;color:#fff;padding:20px;direction:rtl"><h2>📊 إحصائيات استراحة أرينا</h2><p>آخر ٣٠ يوم: <b>' + tot + '</b> زائر (مجموع الأيام) • <b>' + views + '</b> مشاهدة</p><table border="1" cellpadding="8" style="border-collapse:collapse;border-color:#333"><tr><th>اليوم</th><th>زوّار</th><th>مشاهدات</th><th>الصفحات</th></tr>' + rows + '</table><p style="color:#9aa">ملاحظة: بدون Supabase الأرقام تُمسح لما السيرفر ينام ويصحى.</p></body>';
};

const server = http.createServer(async (req, res) => {
  const url = req.url.split("?")[0], ip = ipOf(req);
  try {
    if (req.method === "GET" && ["/", "/index.html", "/play", "/daily", "/privacy"].includes(url)) countVisit(req, url, ip);
    if (req.method === "GET" && url === "/stats") { const k = new URL(req.url, "http://x").searchParams.get("k") || ""; if (!ADMIN_KEY || sha(k) !== sha(ADMIN_KEY)) return send(res, 404, "not found", "text/plain"); return send(res, 200, statsPage(), "text/html; charset=utf-8"); }
    if (req.method === "GET" && (url === "/" || url === "/index.html")) {
      const s = sessionOf(req);
      return send(res, 200, s ? (isActive(s) ? page("game.html") : page("gate.html")) : adPage("home.html"), "text/html; charset=utf-8");
    }
    if (req.method === "GET" && url === "/play" && process.env.OPEN_PLAY !== "0") return send(res, 200, adPage("game.html"), "text/html; charset=utf-8");
    if (req.method === "GET" && url === "/ads.txt") return send(res, ADS ? 200 : 404, ADS ? "google.com, pub-" + ADS.slice(7) + ", DIRECT, f08c47fec0942fa0\n" : "not found", "text/plain; charset=utf-8");
    if (req.method === "GET" && url === "/privacy") return send(res, 200, adPage("privacy.html"), "text/html; charset=utf-8");
    if (req.method === "GET" && url === "/daily") return send(res, 200, adPage("daily.html"), "text/html; charset=utf-8");
    if (req.method === "GET" && (url === "/logo.svg" || url === "/favicon.ico")) return send(res, 200, page("logo.svg"), "image/svg+xml");
    if (req.method === "GET" && url === "/robots.txt") return send(res, 200, "User-agent: *\nAllow: /\nDisallow: /admin\nSitemap: https://" + req.headers.host + "/sitemap.xml\n", "text/plain; charset=utf-8");
    if (req.method === "GET" && url === "/sitemap.xml") return send(res, 200, '<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://' + req.headers.host + '/</loc></url><url><loc>https://' + req.headers.host + '/daily</loc></url><url><loc>https://' + req.headers.host + '/play</loc></url><url><loc>https://' + req.headers.host + '/privacy</loc></url></urlset>', "application/xml");
    if (req.method === "GET" && url === "/login") { const s = sessionOf(req); return send(res, 200, s && isActive(s) ? page("game.html") : page("gate.html"), "text/html; charset=utf-8"); }
    if (req.method === "GET" && url === "/admin") return send(res, 200, page("admin.html"), "text/html; charset=utf-8");

    if (req.method === "GET" && url === "/api/config") return json(res, 200, { google: GOOGLE_ID || null, buy: process.env.BUY_URL || "", price: process.env.PRICE_TEXT || "" });

    if (req.method === "POST" && url === "/api/google") {
      if (!GOOGLE_ID) return json(res, 503, { error: "الدخول بقوقل غير مفعّل." });
      if (limited("go:" + ip, 20, 600e3)) return json(res, 429, { error: "محاولات كثيرة. حاول بعد ١٠ دقائق." });
      const b = await readBody(req);
      let t;
      try {
        const r = await fetch(TOKENINFO + "?id_token=" + encodeURIComponent(String(b.credential || "")));
        t = await r.json(); if (!r.ok) t = null;
      } catch (e) { t = null; }
      const okIss = t && (t.iss === "accounts.google.com" || t.iss === "https://accounts.google.com");
      if (!t || t.aud !== GOOGLE_ID || !okIss || String(t.email_verified) !== "true" || !t.sub || !t.email || Number(t.exp) * 1000 < Date.now())
        return json(res, 401, { error: "تعذّر التحقق من حساب قوقل." });
      let acc = accounts.find(a => a.gid === t.sub);
      if (!acc) { acc = { user: String(t.email).toLowerCase(), gid: t.sub, created: new Date().toISOString(), code: null, sessions: [] }; accounts.push(acc); }
      return json(res, 200, { ok: true }, { "Set-Cookie": newSession(acc) });
    }

    if (req.method === "GET" && url === "/api/me") {
      const s = sessionOf(req);
      return s ? json(res, 200, { user: s.user, activated: isActive(s) }) : json(res, 401, { error: "غير مسجّل" });
    }
    if (req.method === "POST" && url === "/api/logout") {
      const s = sessionOf(req), t = cookieOf(req, "rg");
      if (s) { s.sessions = s.sessions.filter(x => x !== sha(t)); save(); }
      return json(res, 200, { ok: true }, { "Set-Cookie": "rg=; HttpOnly; Path=/; Max-Age=0" });
    }

    if (req.method === "POST" && url === "/api/signup") {
      if (limited("su:" + ip, 8, 3600e3)) return json(res, 429, { error: "محاولات كثيرة. حاول لاحقًا." });
      const b = await readBody(req), user = userKey(b.user), pass = String(b.pass || "");
      if (!/^[\p{L}\p{N}_]{3,20}$/u.test(user)) return json(res, 400, { error: "اسم المستخدم من ٣ إلى ٢٠ حرف أو رقم بدون مسافات." });
      if (pass.length < 6 || pass.length > 100) return json(res, 400, { error: "كلمة المرور لازم تكون ٦ أحرف على الأقل." });
      if (accounts.some(a => a.user === user)) return json(res, 409, { error: "اسم المستخدم محجوز، جرّب غيره." });
      const salt = crypto.randomBytes(16).toString("hex");
      const acc = { user, salt, pass: hashPass(pass, salt), created: new Date().toISOString(), code: null, sessions: [] };
      accounts.push(acc);
      return json(res, 200, { ok: true }, { "Set-Cookie": newSession(acc) });
    }

    if (req.method === "POST" && url === "/api/login") {
      const b = await readBody(req), user = userKey(b.user);
      if (limited("li:" + ip, 15, 600e3) || limited("lu:" + user, 8, 600e3)) return json(res, 429, { error: "محاولات كثيرة. حاول بعد ١٠ دقائق." });
      const acc = accounts.find(a => a.user === user);
      const ok = acc && acc.pass && crypto.timingSafeEqual(Buffer.from(hashPass(String(b.pass || ""), acc.salt)), Buffer.from(acc.pass));
      if (!ok) return json(res, 401, { error: "الاسم أو كلمة المرور غلط." });
      return json(res, 200, { ok: true }, { "Set-Cookie": newSession(acc) });
    }

    if (req.method === "POST" && url === "/api/redeem") {
      const acc = sessionOf(req);
      if (!acc) return json(res, 401, { error: "سجّل دخولك أول." });
      if (limited("rd:" + acc.user, 8, 600e3) || limited("rd:" + ip, 20, 600e3)) return json(res, 429, { error: "محاولات كثيرة. حاول بعد ١٠ دقائق." });
      if (isActive(acc)) return json(res, 200, { ok: true });
      const b = await readBody(req), c = codes.find(x => x.code === norm(b.code));
      if (!c || c.revoked) return json(res, 404, { error: "الكود غير صحيح." });
      if (accounts.some(a => a.code === c.code)) return json(res, 409, { error: "هذا الكود مستخدم من قبل." });
      acc.code = c.code; c.usedAt = new Date().toISOString(); save();
      return json(res, 200, { ok: true });
    }

    if (url.startsWith("/admin/api/")) {
      if (limited("admin:" + ip, 60, 600e3)) return json(res, 429, { error: "كثير" });
      if (!ADMIN_KEY) return json(res, 503, { error: "ما تم ضبط ADMIN_KEY في السيرفر." });
      if (!adminOk(req)) return json(res, 401, { error: "مفتاح الإدارة غلط." });
      if (req.method === "GET" && url === "/admin/api/codes") return json(res, 200, codes.map(codeView));
      const b = await readBody(req);
      if (url === "/admin/api/gen") {
        const n = Math.min(500, Math.max(1, parseInt(b.n, 10) || 1)), note = String(b.note || "").slice(0, 60), out = [];
        for (let i = 0; i < n; i++) { let c; do c = newCode(); while (codes.some(x => x.code === c)); codes.push({ code: c, note, created: new Date().toISOString(), usedAt: null, revoked: false }); out.push(fmt(c)); }
        save(); return json(res, 200, { codes: out });
      }
      const c = codes.find(x => x.code === norm(b.code));
      if (!c) return json(res, 404, { error: "كود غير موجود." });
      if (url === "/admin/api/revoke") { c.revoked = !c.revoked; save(); return json(res, 200, { ok: true, revoked: c.revoked }); }
      if (url === "/admin/api/free") { accounts.forEach(a => { if (a.code === c.code) a.code = null; }); c.usedAt = null; save(); return json(res, 200, { ok: true }); }
    }
    send(res, 404, "غير موجود", "text/plain; charset=utf-8");
  } catch (e) { json(res, 400, { error: "طلب غير صالح." }); }
});
init().then(() => server.listen(PORT, () => console.log("يعمل على المنفذ " + PORT + (ADMIN_KEY ? "" : "  (تنبيه: ADMIN_KEY غير مضبوط)"))))
.catch(e => { console.error(e); process.exit(1); });
