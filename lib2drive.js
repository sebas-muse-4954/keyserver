// lib2drive.js — LIB2-DRIVE (tienda de Sebas, revivida 2026-12-31).
// Entrada SIN key: solo usuario. Primera entrada registra usuario+HWID+IP;
// despues el mismo usuario solo entra desde el mismo HWID. Proxy/VPN se
// bloquea con chequeo ip-api (proxy/hosting) + headers de proxy. Datos en
// Supabase config: lib2drive_users, lib2drive_catalog, lib2drive_kill,
// lib2drive_session_secret. El secreto admin NO va en el codigo: solo su
// hash SHA-256; el texto vive local en ~/workspace/lib2-drive/admin-secret.txt
const crypto = require("crypto");

const ADMIN_HASH = "732c20f0b6bebd6ecaf2bde93d18aa7832301efa74e99e192241d0e92fa7915b";
const SESSION_DAYS = 7;

const hits = new Map();
function rateLimited(ip, maxPerMin, bucket) {
  const key = bucket + ":" + ip;
  const now = Date.now();
  const arr = (hits.get(key) || []).filter((t) => now - t < 60000);
  if (arr.length >= maxPerMin) { hits.set(key, arr); return true; }
  arr.push(now); hits.set(key, arr);
  if (hits.size > 5000) hits.clear();
  return false;
}

function sendJson(res, code, obj) {
  res.writeHead(code, { "Content-Type": "application/json" });
  res.end(JSON.stringify(obj));
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    const c = []; let s = 0;
    req.on("data", (d) => { s += d.length; if (s > 65536) { reject(new Error("big")); req.destroy(); return; } c.push(d); });
    req.on("end", () => resolve(Buffer.concat(c).toString("utf8")));
    req.on("error", reject);
  });
}

async function cfgGet(sb, key) {
  const rows = await sb("GET", "config", `?key=eq.${encodeURIComponent(key)}&select=value&limit=1`);
  return rows && rows[0] ? rows[0].value : null;
}
async function cfgSet(sb, key, value) {
  await sb("POST", "config", "", { key, value }, { Prefer: "resolution=merge-duplicates" });
}
async function loadJson(sb, key, fallback) {
  try { const v = await cfgGet(sb, key); return v ? JSON.parse(v) : fallback; } catch { return fallback; }
}

async function sessionSecret(sb) {
  let s = await cfgGet(sb, "lib2drive_session_secret");
  if (!s) { s = crypto.randomBytes(32).toString("hex"); await cfgSet(sb, "lib2drive_session_secret", s); }
  return s;
}
function signToken(secret, user, hwid) {
  const payload = Buffer.from(JSON.stringify({ u: user, h: hwid, exp: Math.floor(Date.now() / 1000) + SESSION_DAYS * 86400 })).toString("base64url");
  const sig = crypto.createHmac("sha256", secret).update(payload).digest("base64url");
  return payload + "." + sig;
}
function verifyToken(secret, token) {
  if (!token || typeof token !== "string") return null;
  const [payload, sig] = token.split(".");
  if (!payload || !sig) return null;
  const expect = crypto.createHmac("sha256", secret).update(payload).digest("base64url");
  if (sig.length !== expect.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expect))) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (!data.u || data.exp < Math.floor(Date.now() / 1000)) return null;
    return data;
  } catch { return null; }
}

function clientIp(req) {
  const xff = String(req.headers["x-forwarded-for"] || "");
  const first = xff.split(",")[0].trim();
  return first || String(req.headers["x-real-ip"] || req.socket?.remoteAddress || "").trim();
}

// Deteccion proxy/VPN sin API de paga: ip-api.com (gratis, sin key) marca
// proxy/hosting. Headers clasicos de proxy tambien bloquean. Si ip-api no
// responde, NO se bloquea (deteccion parcial, se reporta vpnCheck:"skip").
const ipCache = new Map();
async function vpnCheck(req, ip) {
  const h = req.headers;
  if (h["via"] || h["x-proxy-id"] || h["proxy-connection"] || h["forwarded"]) {
    return { blocked: true, reason: "proxy_headers" };
  }
  if (!ip || ip === "127.0.0.1" || ip === "::1") return { blocked: false, check: "local" };
  const cached = ipCache.get(ip);
  if (cached && Date.now() - cached.at < 3600000) return cached.result;
  let result;
  try {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), 2500);
    const r = await fetch(`http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,proxy,hosting,countryCode,isp`, { signal: ctrl.signal });
    clearTimeout(t);
    const j = await r.json();
    if (j && j.status === "success") {
      result = (j.proxy || j.hosting)
        ? { blocked: true, reason: j.proxy ? "proxy_ip" : "hosting_ip", country: j.countryCode || "" }
        : { blocked: false, check: "ok", country: j.countryCode || "" };
    } else result = { blocked: false, check: "skip" };
  } catch { result = { blocked: false, check: "skip" }; }
  ipCache.set(ip, { at: Date.now(), result });
  if (ipCache.size > 2000) ipCache.clear();
  return result;
}

function isAdmin(req) {
  const s = String(req.headers["x-admin-secret"] || "");
  if (!s) return false;
  const hash = crypto.createHash("sha256").update(s).digest("hex");
  return hash.length === ADMIN_HASH.length && crypto.timingSafeEqual(Buffer.from(hash), Buffer.from(ADMIN_HASH));
}

const DEFAULT_CATALOG = [
  { id: "esp-granny", name: "ESP GRANNY v14", desc: "AIM a la cabeza con IA pa Granny y Arena", version: "14", url: "" },
  { id: "chat-lib2", name: "CHAT LIB2 v1", desc: "Chat privado con LIB2 MODS por nuestro servidor", version: "1", url: "" },
  { id: "disfraz-green", name: "DISFRAZ GREEN v3", desc: "Disfraza y clona APKs con nombre e icono nuevos", version: "3", url: "" },
];

async function lib2driveHandler(req, res, p, sb) {
  if (!p.startsWith("/lib2drive/")) return false;
  try {
    if (p === "/lib2drive/health" && req.method === "GET") {
      sendJson(res, 200, { ok: true, service: "lib2-drive" }); return true;
    }
    const ip = clientIp(req);

    // ---- Admin ----
    if (p.startsWith("/lib2drive/admin/")) {
      if (!isAdmin(req)) { sendJson(res, 401, { ok: false, error: "unauthorized" }); return true; }
      const body = req.method === "POST" ? JSON.parse(await readBody(req) || "{}") : {};
      if (p === "/lib2drive/admin/users") {
        const users = await loadJson(sb, "lib2drive_users", {});
        sendJson(res, 200, { ok: true, users }); return true;
      }
      if (p === "/lib2drive/admin/catalog") {
        if (!Array.isArray(body.catalog)) { sendJson(res, 400, { ok: false, error: "bad_catalog" }); return true; }
        const clean = body.catalog.slice(0, 100).map((a) => ({
          id: String(a.id || "").slice(0, 60), name: String(a.name || "").slice(0, 80),
          desc: String(a.desc || "").slice(0, 300), version: String(a.version || "").slice(0, 20),
          url: String(a.url || "").slice(0, 500),
        })).filter((a) => a.id && a.name);
        await cfgSet(sb, "lib2drive_catalog", JSON.stringify(clean));
        sendJson(res, 200, { ok: true, count: clean.length }); return true;
      }
      if (p === "/lib2drive/admin/kill") {
        await cfgSet(sb, "lib2drive_kill", body.kill === true ? "1" : "0");
        sendJson(res, 200, { ok: true, kill: body.kill === true }); return true;
      }
      if (p === "/lib2drive/admin/revoke" || p === "/lib2drive/admin/delete-user") {
        const users = await loadJson(sb, "lib2drive_users", {});
        const key = String(body.user || "").trim().toLowerCase();
        if (!users[key]) { sendJson(res, 404, { ok: false, error: "unknown_user" }); return true; }
        if (p.endsWith("delete-user")) delete users[key];
        else users[key].revoked = body.revoked !== false;
        await cfgSet(sb, "lib2drive_users", JSON.stringify(users));
        sendJson(res, 200, { ok: true }); return true;
      }
      sendJson(res, 404, { ok: false }); return true;
    }

    // ---- Kill switch ----
    if ((await cfgGet(sb, "lib2drive_kill")) === "1") {
      sendJson(res, 503, { ok: false, error: "cerrado", msg: "LIB2-DRIVE esta cerrado por ahora" }); return true;
    }

    // ---- Login: solo usuario + HWID, sin KEY ----
    if (p === "/lib2drive/login" && req.method === "POST") {
      if (rateLimited(ip, 10, "login")) { sendJson(res, 429, { ok: false, error: "rate", msg: "Espera un minuto" }); return true; }
      const body = JSON.parse(await readBody(req) || "{}");
      const user = String(body.user || "").trim().slice(0, 40);
      const hwid = String(body.hwid || "").trim().toLowerCase();
      if (!/^[A-Za-z0-9_.-]{3,40}$/.test(user)) { sendJson(res, 400, { ok: false, error: "bad_user", msg: "Usuario de 3 a 40 letras/numeros" }); return true; }
      if (!/^[a-f0-9]{32,128}$/.test(hwid)) { sendJson(res, 400, { ok: false, error: "bad_hwid", msg: "No se pudo leer tu dispositivo" }); return true; }

      // Admin con secreto puede probar sin que su IP de datacenter bloquee.
      const vpn = isAdmin(req) ? { blocked: false, check: "admin" } : await vpnCheck(req, ip);
      if (vpn.blocked) {
        sendJson(res, 403, { ok: false, error: "vpn_proxy", msg: "No se permiten VPN ni proxys. Apagala y entra con tu internet normal" });
        return true;
      }

      const users = await loadJson(sb, "lib2drive_users", {});
      const key = user.toLowerCase();
      const now = Math.floor(Date.now() / 1000);
      let rec = users[key];
      if (rec && rec.revoked) { sendJson(res, 403, { ok: false, error: "revoked", msg: "Tu usuario esta bloqueado" }); return true; }
      if (rec && rec.hwid !== hwid) {
        sendJson(res, 403, { ok: false, error: "otro_dispositivo", msg: "Ese usuario ya esta amarrado a otro telefono" });
        return true;
      }
      if (!rec) {
        // Un HWID = un usuario: no registrar otro nombre desde el mismo telefono.
        const taken = Object.values(users).find((u) => u.hwid === hwid && !u.revoked);
        if (taken) { sendJson(res, 403, { ok: false, error: "hwid_usado", msg: "Este telefono ya tiene usuario: " + taken.user }); return true; }
        rec = { user, hwid, ip, country: vpn.country || "", ips: [{ ip, at: now }], created: now, last: now, revoked: false };
        users[key] = rec;
      } else {
        // IP sospechosa: pais distinto al registrado o muchas IPs en 24h.
        if (vpn.country && rec.country && vpn.country !== rec.country) {
          sendJson(res, 403, { ok: false, error: "ip_sospechosa", msg: "Tu IP cambio de pais, entrada bloqueada" });
          return true;
        }
        const recent = (rec.ips || []).filter((x) => now - x.at < 86400);
        const distinct = new Set(recent.map((x) => x.ip));
        if (!distinct.has(ip) && distinct.size >= 5) {
          sendJson(res, 403, { ok: false, error: "ip_sospechosa", msg: "Demasiadas IPs en un dia, entrada bloqueada" });
          return true;
        }
        if (rec.ip !== ip) { rec.ips = [...recent, { ip, at: now }].slice(-10); rec.ip = ip; }
        if (vpn.country) rec.country = vpn.country;
        rec.last = now;
      }
      await cfgSet(sb, "lib2drive_users", JSON.stringify(users));
      const token = signToken(await sessionSecret(sb), rec.user, hwid);
      sendJson(res, 200, { ok: true, user: rec.user, token, msg: "Bienvenido a LIB2-DRIVE" });
      return true;
    }

    // ---- Catalogo y descarga: solo con sesion valida ----
    if ((p === "/lib2drive/catalog" || p === "/lib2drive/download") && req.method === "GET") {
      if (rateLimited(ip, 60, "catalog")) { sendJson(res, 429, { ok: false, error: "rate" }); return true; }
      const auth = String(req.headers["authorization"] || "").replace(/^Bearer\s+/i, "");
      const sess = verifyToken(await sessionSecret(sb), auth);
      if (!sess) { sendJson(res, 401, { ok: false, error: "sin_sesion", msg: "Entra primero con tu usuario" }); return true; }
      const users = await loadJson(sb, "lib2drive_users", {});
      const rec = users[String(sess.u).toLowerCase()];
      if (!rec || rec.revoked || rec.hwid !== sess.h) { sendJson(res, 403, { ok: false, error: "sesion_invalida" }); return true; }
      const catalog = await loadJson(sb, "lib2drive_catalog", DEFAULT_CATALOG);
      if (p === "/lib2drive/catalog") {
        sendJson(res, 200, { ok: true, user: rec.user, apps: catalog.map(({ url, ...a }) => ({ ...a, downloadable: !!url })) });
        return true;
      }
      const url = new URL(req.url, "http://x");
      const app = catalog.find((a) => a.id === url.searchParams.get("id"));
      if (!app) { sendJson(res, 404, { ok: false, error: "unknown_app" }); return true; }
      if (!app.url) { sendJson(res, 404, { ok: false, error: "sin_descarga", msg: "Todavia no hay descarga pa esta app" }); return true; }
      sendJson(res, 200, { ok: true, name: app.name, url: app.url });
      return true;
    }

    sendJson(res, 404, { ok: false }); return true;
  } catch (e) {
    console.error("lib2drive", e.message);
    sendJson(res, 500, { ok: false, error: "internal" }); return true;
  }
}

module.exports = { lib2driveHandler };
