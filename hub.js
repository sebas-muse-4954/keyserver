// hub.js — VEXEL APPS: catálogo de APKs (bots de WhatsApp, juegos locales
// y juegos en línea) con seguridad desde el servidor. Autor: BUENO.
//   GET  /hub/health  -> {ok, service:"vexel-apps"}
//   GET  /hub/catalog -> {ok, plan, apps:[...], counts:{free,vip}}
//                        (bots de ejemplo Próximamente; juegos vacíos)
//   POST /hub/publish -> valida y guarda PENDIENTE de revisión, nunca publica
//                        directo. Nada de secretos en respuestas ni logs.
//   GET  /hub/control -> control remoto de la app (kill / versión mínima /
//                        actualización). Público, sin secretos.
//   POST /hub/admin/control -> cambia el control; exige header
//                        x-admin-secret. Así se mata o se actualiza la app
//                        desde el servidor sin tocar el APK.
//   POST /hub/session -> {versionCode, sig}: valida firma del APK y el
//                        control, devuelve token corto firmado (HMAC).
//   POST /hub/access  -> {plan, password?, hwid, versionCode, sig, model}:
//                        acceso FREE o VIP (contraseña verificada contra
//                        hash en Supabase), registra el HWID y devuelve
//                        token con plan. Sin firma buena no hay acceso.
//   POST /hub/admin/vip-password -> cambia la contraseña VIP (hash).
//   POST /hub/admin/vip-keys -> genera keys VIP flexibles (1|5|10,
//                        durationMinutes 0 = sin vencimiento o days
//                        legacy, maxUsers 0 = infinita o 1..999); en
//                        claro solo en esta respuesta, como hash.
//   GET  /hub/admin/vip-keys -> lista keys (id, estado, duración,
//                        límite, usuarios que canjearon).
//   POST /hub/admin/vip-keys/disable -> da de baja una key por id.
//   POST /hub/admin/vip-keys/delete  -> elimina la key del registro.
//                        /hub/access canjea keys: cada correo+HWID
//                        ocupa un cupo y vence por su cuenta.
//   POST /hub/account/register -> crea cuenta (correo + contraseña),
//                        UNA cuenta por teléfono (HWID) y un teléfono
//                        por cuenta. Contraseña solo hash scrypt con sal.
//   POST /hub/account/login    -> entra con correo + contraseña.
//   POST /hub/account/me       -> valida el token de cuenta guardado.
//                        /hub/access exige token de cuenta válido y el
//                        plan FREE/VIP queda ligado a la cuenta.
//   GET  /hub/catalog exige header x-hub-token válido: sin firma buena
//                        el servidor no entrega contenido. Cada app lleva
//                        photoUrl, likes, likedByMe (header opcional
//                        x-account-token) y commentsCount.
//   Foto/likes/comentarios (X-DRIVE): la foto de cada entrada vive
//   aparte en Supabase config hub_photos {entryId:{b64,mime,hash}}
//   (nunca dentro del JSON del catálogo) y se sirve en GET
//   /hub/photo?id= con caché larga. Likes y comentarios viven en
//   hub_social {likes:{appId:[correo...]}, comments:{appId:[...]}};
//   un like por cuenta (toggle), comentarios máx 20 caracteres sin
//   HTML, UNO por cuenta por entrada (409 ya_comentaste; si borra el
//   suyo puede comentar otra vez) y anti-spam 3/minuto por cuenta.
//   Publicar/editar acepta photoBase64 (JPEG/PNG/WebP, máx 500 KB,
//   magic bytes) y el admin modera con GET/DELETE /hub/admin/comments.
//   GET /hub/announcements -> {ok, free:{enabled,title,body},
//   vip:{...}} público (sin secretos, con rate limit); el texto vive
//   en Supabase config hub_announcements y si no existe salen los
//   defaults de ANNOUNCEMENT_DEFAULTS. El admin lo lee/guarda con
//   GET/POST /hub/admin/announcements (título máx 80, cuerpo máx
//   400, sin HTML).
//   POST /hub/free-key -> key gratis de 7 horas (durationMinutes
//   420, maxUsers 1) para la cuenta verificada, una cada 7 horas por
//   cuenta Y por HWID (registro en hub_free_keys
//   {byEmail, byHwid}); la key se crea en hub_vip_keys y se canjea
//   normal en /hub/access. Antes de 7 h: 409 key_gratis_en_espera.
//   Web pública X-DRIVE: GET / (con meta de verificación Monetag) y
//   GET /generar-key. Son 5 anuncios, 10 s de espera por paso
//   impuesta en servidor: POST /hub/web-key/start {email,hwid} ->
//   {ok,token,step:0,totalSteps:5,waitSeconds:10,smartlink};
//   POST /hub/web-key/step {token} exige >=10 s desde el token
//   anterior y devuelve el token del paso siguiente;
//   POST /hub/web-key/generate {token} solo tras el paso 5 crea la
//   key de 7 horas (hub_vip_keys, durationMinutes 420, maxUsers 1).
//   Una cada 7 horas por persona: registro con la última generación
//   hub_web_keys por hash correo+HWID y hash de IP de respaldo; si
//   aún no pasan 7 h, start/step/generate responden 409
//   key_gratis_en_espera con cuánto falta. El SmartLink vive en hub_ad_config
//   {smartlink}, GET/POST /hub/admin/ad-config (adminOk, https).
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

let secrets = {};
try {
  secrets = JSON.parse(fs.readFileSync(path.join(__dirname, "secrets.json"), "utf8"));
} catch {}

const SUPABASE_URL = (process.env.SUPABASE_URL || secrets.supabaseUrl || "").replace(/\/$/, "");
const SUPABASE_KEY =
  process.env.SUPABASE_SERVICE_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY || secrets.supabaseServiceKey || "";

const CATEGORIES = ["bots", "local", "online"];
const MAX_PENDING = 100;

// Bots de ejemplo (v12): se ven en la sesión Bots marcados
// "Próximamente", sin descarga. Cuando se metan bots reales se
// cambia este catálogo (o hub_catalog en Supabase) sin tocar el APK.
// Cada entrada lleva platform (whatsapp|telegram) y plan (free|vip);
// los contadores de la app salen de aquí.
const SEED = [
  { id: "bot-wa-free-1", name: "Bot WhatsApp FREE 1", category: "bots",
    platform: "whatsapp", plan: "free", version: "1.0", author: "VEXEL APPS",
    description: "Bot de WhatsApp gratis de ejemplo. Todavía no está disponible.",
    downloadUrl: "", icon: "🤖", note: "Próximamente" },
  { id: "bot-wa-free-2", name: "Bot WhatsApp FREE 2", category: "bots",
    platform: "whatsapp", plan: "free", version: "1.0", author: "VEXEL APPS",
    description: "Otro bot de WhatsApp gratis de ejemplo. Todavía no está disponible.",
    downloadUrl: "", icon: "🤖", note: "Próximamente" },
  { id: "bot-tg-free-1", name: "Bot Telegram FREE 1", category: "bots",
    platform: "telegram", plan: "free", version: "1.0", author: "VEXEL APPS",
    description: "Bot de Telegram gratis de ejemplo. Todavía no está disponible.",
    downloadUrl: "", icon: "🤖", note: "Próximamente" },
  { id: "bot-wa-vip-1", name: "Bot WhatsApp VIP 1", category: "bots",
    platform: "whatsapp", plan: "vip", version: "1.0", author: "VEXEL APPS",
    description: "Bot de WhatsApp de paga de ejemplo. Todavía no está disponible.",
    downloadUrl: "", icon: "👑", note: "Próximamente" },
  { id: "bot-tg-vip-1", name: "Bot Telegram VIP 1", category: "bots",
    platform: "telegram", plan: "vip", version: "1.0", author: "VEXEL APPS",
    description: "Bot de Telegram de paga de ejemplo. Todavía no está disponible.",
    downloadUrl: "", icon: "👑", note: "Próximamente" },
];

// Rate limit en memoria por IP (serverless: best-effort).
const hits = new Map();
function rateLimited(ip, limit) {
  const now = Date.now();
  const arr = (hits.get(ip) || []).filter((t) => now - t < 60000);
  arr.push(now);
  hits.set(ip, arr);
  return arr.length > limit;
}

function sendJson(res, code, obj) {
  res.writeHead(code, { "Content-Type": "application/json" });
  res.end(JSON.stringify(obj));
}

function readBody(req, maxBytes = 16384) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size > maxBytes) reject(new Error("body_too_big"));
      else chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

async function configGet(key) {
  if (!SUPABASE_URL || !SUPABASE_KEY) return null;
  try {
    const res = await fetch(
      `${SUPABASE_URL}/rest/v1/config?key=eq.${encodeURIComponent(key)}&select=value&limit=1`,
      { headers: { apikey: SUPABASE_KEY, Authorization: `Bearer ${SUPABASE_KEY}` } }
    );
    const rows = await res.json();
    return rows?.[0]?.value ?? null;
  } catch {
    return null;
  }
}

async function configSet(key, value) {
  if (!SUPABASE_URL || !SUPABASE_KEY) return false;
  try {
    const res = await fetch(`${SUPABASE_URL}/rest/v1/config`, {
      method: "POST",
      headers: {
        apikey: SUPABASE_KEY,
        Authorization: `Bearer ${SUPABASE_KEY}`,
        "Content-Type": "application/json",
        Prefer: "resolution=merge-duplicates",
      },
      body: JSON.stringify({ key, value }),
    });
    return res.ok;
  } catch {
    return false;
  }
}

const str = (v, max) => (typeof v === "string" ? v.trim().slice(0, max) : "");
const hasHtml = (s) => /[<>]/.test(s) || /javascript:|data:|vbscript:/i.test(s);

// ---- Control remoto de VEXEL APPS (kill / actualización) ----
const ADMIN_SECRET = process.env.ADMIN_SECRET || secrets.adminSecret || "";

const CONTROL_DEFAULTS = {
  kill: false,
  minVersion: 1,
  latestVersion: 7,
  updateUrl: "",
  title: "Nueva versión",
  message: "Hay una nueva versión de VEXEL APPS. Descárgala para seguir.",
};

function validHttpsUrl(u) {
  if (!u.startsWith("https://") || u.length < 12 || u.length > 500) return false;
  if (hasHtml(u)) return false;
  try {
    const parsed = new URL(u);
    return parsed.protocol === "https:" && parsed.hostname.includes(".");
  } catch {
    return false;
  }
}

// Limpia un control guardado: cualquier valor raro cae al default seguro.
function cleanControl(raw) {
  const c = raw && typeof raw === "object" ? raw : {};
  const intOr = (v, def) =>
    Number.isInteger(v) && v >= 1 && v <= 100000 ? v : def;
  const updateUrl = typeof c.updateUrl === "string" ? c.updateUrl.trim() : "";
  const title = str(c.title, 80);
  const message = str(c.message, 300);
  return {
    kill: c.kill === true,
    minVersion: intOr(c.minVersion, CONTROL_DEFAULTS.minVersion),
    latestVersion: intOr(c.latestVersion, CONTROL_DEFAULTS.latestVersion),
    updateUrl: updateUrl === "" || validHttpsUrl(updateUrl) ? updateUrl : "",
    title: title && !hasHtml(title) ? title : CONTROL_DEFAULTS.title,
    message: message && !hasHtml(message) ? message : CONTROL_DEFAULTS.message,
  };
}

async function readControl() {
  const raw = await configGet("hub_control");
  if (!raw) return { ...CONTROL_DEFAULTS };
  try {
    return cleanControl(JSON.parse(raw));
  } catch {
    return { ...CONTROL_DEFAULTS };
  }
}

// Autorización admin: acepta el secreto interno del servidor o la
// clave de administrador elegida por el dueño, guardada SOLO como
// hash scrypt con sal en Supabase config hub_admin_key_hash
// ({salt, hash}); nunca en claro en código, repo ni logs.
async function adminOk(req) {
  const given = String(req.headers["x-admin-secret"] || "");
  if (!given || given.length > 256) return false;
  if (ADMIN_SECRET) {
    const a = Buffer.from(given);
    const b = Buffer.from(ADMIN_SECRET);
    if (a.length === b.length && crypto.timingSafeEqual(a, b)) return true;
  }
  try {
    const raw = await configGet("hub_admin_key_hash");
    if (!raw) return false;
    const saved = JSON.parse(raw);
    if (!saved || typeof saved.salt !== "string" || typeof saved.hash !== "string")
      return false;
    const calc = crypto.scryptSync(given, saved.salt, 32).toString("hex");
    const a = Buffer.from(calc);
    const b = Buffer.from(saved.hash);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

// ---- Sesión con firma del APK (blindaje v7) ----
// SHA-256 del certificado con el que se firma VEXEL APPS. Es un hash
// público del certificado, no un secreto: cualquiera puede verlo en el
// APK. Su chiste es que un APK modificado y refirmado con otra llave
// trae otra firma y el servidor no le entrega contenido.
const EXPECTED_SIG =
  "83a882b087fd1f71a75d4c8905177367c311373226a0565e85699e256c99de00";
const TOKEN_TTL_MS = 10 * 60 * 1000;

function sigOk(sig) {
  const given = String(sig || "").toLowerCase().replace(/[^0-9a-f]/g, "");
  if (given.length !== EXPECTED_SIG.length) return false;
  return crypto.timingSafeEqual(Buffer.from(given), Buffer.from(EXPECTED_SIG));
}

const b64url = (buf) =>
  Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

function makeToken(versionCode, plan, hwid) {
  const exp = Date.now() + TOKEN_TTL_MS;
  const payload = b64url(JSON.stringify({
    v: versionCode,
    plan: plan === "vip" ? "vip" : "free",
    hwid: typeof hwid === "string" ? hwid.slice(0, 64) : "",
    exp,
  }));
  const mac = b64url(
    crypto.createHmac("sha256", ADMIN_SECRET).update("hub-session." + payload).digest()
  );
  return { token: payload + "." + mac, exp };
}

// Devuelve los datos del token si la firma HMAC y la expiración van
// bien; si no, null. El plan viaja dentro del token firmado.
function tokenData(token) {
  if (!ADMIN_SECRET || typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const expected = b64url(
    crypto.createHmac("sha256", ADMIN_SECRET).update("hub-session." + parts[0]).digest()
  );
  const a = Buffer.from(parts[1]);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const data = JSON.parse(
      Buffer.from(parts[0].replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8")
    );
    if (!Number.isInteger(data.v) || data.v < 1) return null;
    if (typeof data.exp !== "number" || data.exp <= Date.now()) return null;
    return {
      v: data.v,
      plan: data.plan === "vip" ? "vip" : "free",
      hwid: typeof data.hwid === "string" ? data.hwid : "",
      exp: data.exp,
    };
  } catch {
    return null;
  }
}

function tokenOk(token) {
  return tokenData(token) !== null;
}

// Sesión: solo con la firma correcta y sin kill/versión vieja.
async function handleSession(payload) {
  const versionCode = payload ? payload.versionCode : null;
  if (!Number.isInteger(versionCode) || versionCode < 1 || versionCode > 100000)
    return { code: 400, body: { ok: false, error: "bad_version" } };
  if (!sigOk(payload.sig))
    return { code: 403, body: { ok: false, error: "bad_signature" } };
  if (!ADMIN_SECRET)
    return { code: 503, body: { ok: false, error: "storage_unavailable" } };
  const control = await readControl();
  if (control.kill || versionCode < control.minVersion)
    return { code: 403, body: { ok: false, error: "blocked", ...control } };
  const hwid = typeof payload.hwid === "string" ? payload.hwid.toLowerCase() : "";
  // v11: la sesión también exige cuenta válida de este teléfono.
  const resolved = await resolveAccount(payload.accountToken, hwid);
  if (!resolved)
    return { code: 401, body: { ok: false, error: "bad_account", message: "Primero entra con tu cuenta." } };
  const { token, exp } = makeToken(versionCode, "free", hwid);
  return { code: 200, body: { ok: true, token, exp, plan: "free", email: resolved.email } };
}

// ---- Acceso FREE / VIP con HWID (v9) ----
// La contraseña VIP nunca vive en claro: en Supabase config
// hub_vip_hash va {salt, hash} con SHA-256(salt + ":" + contraseña).
function vipHash(salt, password) {
  return crypto.createHash("sha256").update(salt + ":" + password).digest("hex");
}

async function vipPasswordOk(password) {
  if (typeof password !== "string" || password.length < 1 || password.length > 128)
    return false;
  const raw = await configGet("hub_vip_hash");
  if (!raw) return false;
  try {
    const saved = JSON.parse(raw);
    if (!saved || typeof saved.salt !== "string" || typeof saved.hash !== "string")
      return false;
    const given = vipHash(saved.salt, password);
    const a = Buffer.from(given);
    const b = Buffer.from(saved.hash);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

async function handleAdminVipPassword(payload) {
  const password = typeof payload.password === "string" ? payload.password : "";
  if (password.length < 8 || password.length > 64)
    return { code: 400, body: { ok: false, error: "bad_password", message: "La contraseña VIP debe tener entre 8 y 64 caracteres." } };
  const salt = crypto.randomBytes(16).toString("hex");
  const saved = await configSet("hub_vip_hash", JSON.stringify({ salt, hash: vipHash(salt, password) }));
  if (!saved)
    return { code: 503, body: { ok: false, error: "storage_unavailable", message: "El servidor no pudo guardar la contraseña." } };
  return { code: 200, body: { ok: true, message: "Contraseña VIP actualizada." } };
}

// ---- Keys VIP individuales (generador en VEXEL ADMIN v2) ----
// En Supabase config hub_vip_keys va un mapa hash -> registro, donde
// hash = SHA-256("vexel-vip-v1|" + key), el mismo hash que Firestore.
// La key en claro nunca se guarda: solo se devuelve al generarla.
const MAX_VIP_KEYS = 2000;
const VIP_KEY_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"; // sin 0/O/1/I/L

function vipKeyHash(key) {
  return crypto.createHash("sha256").update("vexel-vip-v1|" + key).digest("hex");
}

function newVipKey() {
  const group = () => {
    let s = "";
    while (s.length < 4) {
      for (const b of crypto.randomBytes(8)) {
        if (b < 248 && s.length < 4) s += VIP_KEY_ALPHABET[b % VIP_KEY_ALPHABET.length];
      }
    }
    return s;
  };
  return `VEXEL-${group()}-${group()}-${group()}`;
}

async function readVipKeys() {
  const raw = await configGet("hub_vip_keys");
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed;
  } catch {}
  return {};
}

async function saveVipKeys(keys) {
  const hashes = Object.keys(keys);
  if (hashes.length > MAX_VIP_KEYS) {
    // Podar primero inactivas viejas; nunca canjeadas activas.
    hashes
      .filter((h) => keys[h] && keys[h].activa === false)
      .sort((a, b) => (keys[a].createdAt || 0) - (keys[b].createdAt || 0))
      .slice(0, hashes.length - MAX_VIP_KEYS)
      .forEach((h) => delete keys[h]);
  }
  return configSet("hub_vip_keys", JSON.stringify(keys));
}

// Keys flexibles (X-DRIVE): cada registro guarda durationMinutes
// (0 = sin vencimiento; days legacy se convierte a minutos),
// maxUsers (0 = infinita, 1..999) y users[] con un canje por
// correo+HWID: {correo, hwid, uid, redeemedAt, expiresAt} donde
// expiresAt es epoch en segundos o null si no vence. El vencimiento
// de cada usuario corre desde SU canje. Keys viejas de un solo
// usuario (correo/hwid/uid/days/expiresAt) se migran en lectura a
// users[] con maxUsers=1; los campos viejos se siguen espejando del
// primer usuario para lectores anteriores.
const MAX_DURATION_MINUTES = 3650 * 24 * 60;

function vipKeyDurationMinutes(rec) {
  if (rec && Number.isInteger(rec.durationMinutes) &&
      rec.durationMinutes >= 0 && rec.durationMinutes <= MAX_DURATION_MINUTES)
    return rec.durationMinutes;
  if (rec && Number.isInteger(rec.days) && rec.days >= 0 && rec.days <= 3650)
    return rec.days * 24 * 60;
  return 0;
}
function vipKeyMaxUsers(rec) {
  return rec && Number.isInteger(rec.maxUsers) &&
    rec.maxUsers >= 0 && rec.maxUsers <= 999 ? rec.maxUsers : 1;
}
function cleanVipKeyUser(u) {
  if (!u || typeof u !== "object") return null;
  const correo = typeof u.correo === "string" ? u.correo : "";
  if (!correo) return null;
  return {
    correo,
    hwid: typeof u.hwid === "string" ? u.hwid : "",
    uid: typeof u.uid === "string" ? u.uid : "",
    redeemedAt: Number.isInteger(u.redeemedAt) && u.redeemedAt > 0 ? u.redeemedAt : 0,
    expiresAt: Number.isInteger(u.expiresAt) && u.expiresAt > 0 ? u.expiresAt : null,
  };
}
// Normaliza un registro (nuevo o viejo) al modelo flexible, en el
// mismo objeto. No guarda nada: quien quiera persistir la migración
// llama saveVipKeys después.
function normalizeVipKey(rec) {
  rec.durationMinutes = vipKeyDurationMinutes(rec);
  rec.maxUsers = vipKeyMaxUsers(rec);
  let users = Array.isArray(rec.users)
    ? rec.users.map(cleanVipKeyUser).filter(Boolean) : [];
  if (!users.length && typeof rec.correo === "string" && rec.correo) {
    const redeemedAt = Number.isInteger(rec.redeemedAt) && rec.redeemedAt > 0
      ? rec.redeemedAt : 0;
    let expiresAt = Number.isInteger(rec.expiresAt) && rec.expiresAt > 0
      ? rec.expiresAt : null;
    if (!expiresAt && rec.durationMinutes > 0 && redeemedAt > 0)
      expiresAt = redeemedAt + rec.durationMinutes * 60;
    users = [{
      correo: rec.correo,
      hwid: typeof rec.hwid === "string" ? rec.hwid : "",
      uid: typeof rec.uid === "string" ? rec.uid : "",
      redeemedAt,
      expiresAt,
    }];
  }
  rec.users = users;
  const first = users[0] || null;
  rec.correo = first ? first.correo : "";
  rec.hwid = first ? first.hwid : "";
  rec.uid = first ? first.uid : "";
  rec.redeemedAt = first ? first.redeemedAt : 0;
  rec.days = Math.floor(rec.durationMinutes / (24 * 60));
  rec.expiresAt = first && first.expiresAt ? first.expiresAt : 0;
  return rec;
}

// Vista pública de una key para el admin: sin el hash, HWID corto
// por usuario. estado: inactiva (dada de baja) / vencida (llena y
// todos vencidos) / agotada (sin cupos) / en_uso / activa.
function vipKeyItem(rawRec) {
  const rec = normalizeVipKey({ ...rawRec });
  const now = Math.floor(Date.now() / 1000);
  const usedCount = rec.users.length;
  const full = rec.maxUsers > 0 && usedCount >= rec.maxUsers;
  const allExpired = usedCount > 0 &&
    rec.users.every((u) => u.expiresAt && u.expiresAt <= now);
  return {
    id: rec.id || "",
    activa: rec.activa !== false,
    estado: rec.activa === false ? "inactiva"
      : full && allExpired ? "vencida"
      : full ? "agotada"
      : usedCount > 0 ? "en_uso" : "activa",
    createdAt: rec.createdAt || 0,
    durationMinutes: rec.durationMinutes,
    maxUsers: rec.maxUsers,
    usedCount,
    users: rec.users.map((u) => ({
      correo: u.correo,
      hwid: u.hwid.slice(0, 8),
      redeemedAt: u.redeemedAt,
      expiresAt: u.expiresAt,
    })),
    // Compatibilidad con lectores anteriores (Admin v3 / v27):
    correo: rec.correo,
    hwid: rec.hwid,
    uid: rec.uid,
    redeemedAt: rec.redeemedAt,
    days: rec.days,
    expiresAt: rec.expiresAt,
  };
}

async function handleAdminVipKeysCreate(payload) {
  const count = payload ? payload.count : null;
  if (![1, 5, 10].includes(count))
    return { code: 400, body: { ok: false, error: "bad_count", message: "Genera 1, 5 o 10 keys." } };
  // Duración: durationMinutes manda; days legacy se convierte.
  let durationMinutes = 0;
  if (payload && payload.durationMinutes !== undefined) {
    if (!Number.isInteger(payload.durationMinutes) || payload.durationMinutes < 0 ||
        payload.durationMinutes > MAX_DURATION_MINUTES)
      return { code: 400, body: { ok: false, error: "bad_duration", message: "La duración debe ser un entero de minutos entre 0 y " + MAX_DURATION_MINUTES + " (0 = sin vencimiento)." } };
    durationMinutes = payload.durationMinutes;
  } else if (payload && payload.days !== undefined) {
    if (!Number.isInteger(payload.days) || payload.days < 0 || payload.days > 3650)
      return { code: 400, body: { ok: false, error: "bad_days", message: "Los días deben ser un entero entre 0 y 3650 (0 = sin vencimiento)." } };
    durationMinutes = payload.days * 24 * 60;
  }
  const maxUsers = payload && payload.maxUsers !== undefined ? payload.maxUsers : 1;
  if (!Number.isInteger(maxUsers) || maxUsers < 0 || maxUsers > 999)
    return { code: 400, body: { ok: false, error: "bad_max_users", message: "El límite de usuarios debe ser un entero entre 0 y 999 (0 = infinita)." } };
  const keys = await readVipKeys();
  const now = Math.floor(Date.now() / 1000);
  const plain = [];
  const items = [];
  for (let i = 0; i < count; i++) {
    let key = newVipKey();
    while (keys[vipKeyHash(key)]) key = newVipKey();
    const rec = normalizeVipKey({
      id: crypto.randomBytes(4).toString("hex"),
      activa: true,
      durationMinutes,
      maxUsers,
      users: [],
      createdAt: now,
    });
    keys[vipKeyHash(key)] = rec;
    plain.push(key);
    items.push(vipKeyItem(rec));
  }
  if (!(await saveVipKeys(keys)))
    return { code: 503, body: { ok: false, error: "storage_unavailable", message: "El servidor no pudo guardar las keys." } };
  return { code: 200, body: { ok: true, keys: plain, items, durationMinutes, maxUsers } };
}

async function handleAdminVipKeysList() {
  const keys = await readVipKeys();
  const items = Object.values(keys)
    .filter((r) => r && typeof r === "object")
    .map(vipKeyItem)
    .sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
  return { code: 200, body: { ok: true, keys: items } };
}

async function handleAdminVipKeysDisable(payload) {
  const id = payload && typeof payload.id === "string" ? payload.id.trim() : "";
  if (!id)
    return { code: 400, body: { ok: false, error: "bad_id", message: "Falta el id de la key." } };
  const keys = await readVipKeys();
  const hash = Object.keys(keys).find((h) => keys[h] && keys[h].id === id);
  if (!hash)
    return { code: 404, body: { ok: false, error: "key_no_existe", message: "Esa key no existe." } };
  keys[hash].activa = false;
  if (!(await saveVipKeys(keys)))
    return { code: 503, body: { ok: false, error: "storage_unavailable", message: "El servidor no pudo desactivar la key." } };
  return { code: 200, body: { ok: true, key: vipKeyItem(keys[hash]) } };
}

// Eliminar de verdad: la key sale del registro y ya no canjea
// (lo escrito cae a bad_password, como key desconocida).
async function handleAdminVipKeysDelete(payload) {
  const id = payload && typeof payload.id === "string" ? payload.id.trim() : "";
  if (!id)
    return { code: 400, body: { ok: false, error: "bad_id", message: "Falta el id de la key." } };
  const keys = await readVipKeys();
  const hash = Object.keys(keys).find((h) => keys[h] && keys[h].id === id);
  if (!hash)
    return { code: 404, body: { ok: false, error: "key_no_existe", message: "Esa key no existe." } };
  delete keys[hash];
  if (!(await saveVipKeys(keys)))
    return { code: 503, body: { ok: false, error: "storage_unavailable", message: "El servidor no pudo eliminar la key." } };
  return { code: 200, body: { ok: true, id, deleted: true } };
}

// Canje de key flexible en /hub/access. Devuelve:
//   {ok:true, durationMinutes, maxUsers, expiresAt} canje o re-entrada
//   {error:"key_inactiva"|"key_agotada"|"key_vencida"} no sirve
//   null si lo escrito no es una key conocida (la app prueba Firestore)
// Cada correo+HWID ocupa un cupo (maxUsers 0 = sin límite) y vence
// durationMinutes después de SU canje (0 = sin vencimiento, null).
async function redeemVipKey(written, email, hwid) {
  if (typeof written !== "string" || written.length < 1 || written.length > 128)
    return null;
  const keys = await readVipKeys();
  const hash = vipKeyHash(written.trim().toUpperCase());
  const rec = keys[hash];
  if (!rec) return null;
  if (rec.activa === false) return { error: "key_inactiva" };
  normalizeVipKey(rec); // migra keys viejas al modelo flexible
  const now = Math.floor(Date.now() / 1000);
  const existing = rec.users.find((u) => u.correo === email && u.hwid === hwid);
  if (existing) {
    if (existing.expiresAt && existing.expiresAt <= now)
      return { error: "key_vencida" };
    return {
      ok: true,
      durationMinutes: rec.durationMinutes,
      maxUsers: rec.maxUsers,
      expiresAt: existing.expiresAt || 0,
    };
  }
  if (rec.maxUsers > 0 && rec.users.length >= rec.maxUsers)
    return { error: "key_agotada" };
  const user = {
    correo: email,
    hwid,
    uid: "",
    redeemedAt: now,
    expiresAt: rec.durationMinutes > 0 ? now + rec.durationMinutes * 60 : null,
  };
  rec.users.push(user);
  normalizeVipKey(rec);
  if (!(await saveVipKeys(keys))) return { error: "storage_unavailable" };
  return {
    ok: true,
    durationMinutes: rec.durationMinutes,
    maxUsers: rec.maxUsers,
    expiresAt: user.expiresAt || 0,
  };
}

const MAX_DEVICES = 500;

// Registro de dispositivos por HWID en Supabase config hub_devices:
// hwid -> {firstSeen, lastSeen, plan, model, versionCode}. Con tope:
// al pasar de MAX_DEVICES se podan los de lastSeen más viejo.
async function registerDevice(hwid, plan, model, versionCode) {
  let devices = {};
  const raw = await configGet("hub_devices");
  if (raw) {
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) devices = parsed;
    } catch {}
  }
  const now = Math.floor(Date.now() / 1000);
  const prev = devices[hwid] && typeof devices[hwid] === "object" ? devices[hwid] : {};
  devices[hwid] = {
    firstSeen: Number.isInteger(prev.firstSeen) ? prev.firstSeen : now,
    lastSeen: now,
    plan,
    model,
    versionCode,
  };
  const keys = Object.keys(devices);
  if (keys.length > MAX_DEVICES) {
    keys
      .sort((a, b) => (devices[a].lastSeen || 0) - (devices[b].lastSeen || 0))
      .slice(0, keys.length - MAX_DEVICES)
      .forEach((k) => delete devices[k]);
  }
  await configSet("hub_devices", JSON.stringify(devices));
}

// ---- Cuentas de usuario (v11) ----
// Una cuenta por teléfono (HWID) y un teléfono por cuenta. En Supabase
// config hub_accounts va un mapa correo -> {salt, hash, hwid, plan,
// model, createdAt, lastSeen}. La contraseña nunca vive en claro:
// hash scrypt con sal aleatoria por cuenta.
const MAX_ACCOUNTS = 1000;
const ACCOUNT_TTL_MS = 30 * 24 * 60 * 60 * 1000;

function normalizeEmail(v) {
  return typeof v === "string" ? v.trim().toLowerCase().slice(0, 120) : "";
}
function emailOk(email) {
  return /^[^\s@<>]{1,64}@[^\s@<>]{1,80}\.[^\s@<>]{2,}$/.test(email);
}
function maskEmail(email) {
  const [user, domain] = String(email).split("@");
  if (!domain) return "***";
  return (user ? user[0] : "*") + "***@" + domain;
}
function accountHash(salt, password) {
  return crypto.scryptSync(password, salt, 32).toString("hex");
}
function accountPasswordOk(account, password) {
  if (!account || typeof password !== "string" || password.length > 128) return false;
  try {
    const given = accountHash(account.salt, password);
    const a = Buffer.from(given);
    const b = Buffer.from(String(account.hash || ""));
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

async function readAccounts() {
  const raw = await configGet("hub_accounts");
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed;
  } catch {}
  return {};
}

async function saveAccounts(accounts) {
  const keys = Object.keys(accounts);
  if (keys.length > MAX_ACCOUNTS) {
    keys
      .sort((a, b) => (accounts[a].lastSeen || 0) - (accounts[b].lastSeen || 0))
      .slice(0, keys.length - MAX_ACCOUNTS)
      .forEach((k) => delete accounts[k]);
  }
  return configSet("hub_accounts", JSON.stringify(accounts));
}

function findAccountByHwid(accounts, hwid) {
  for (const email of Object.keys(accounts)) {
    if (accounts[email] && accounts[email].hwid === hwid) return email;
  }
  return null;
}

// Token de cuenta firmado HMAC (30 días): lleva correo + HWID.
function makeAccountToken(email, hwid) {
  const exp = Date.now() + ACCOUNT_TTL_MS;
  const payload = b64url(JSON.stringify({ typ: "account", email, hwid, exp }));
  const mac = b64url(
    crypto.createHmac("sha256", ADMIN_SECRET).update("hub-account." + payload).digest()
  );
  return { token: payload + "." + mac, exp };
}

function accountTokenData(token) {
  if (!ADMIN_SECRET || typeof token !== "string" || token.length > 2000) return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const expected = b64url(
    crypto.createHmac("sha256", ADMIN_SECRET).update("hub-account." + parts[0]).digest()
  );
  const a = Buffer.from(parts[1]);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const data = JSON.parse(
      Buffer.from(parts[0].replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8")
    );
    if (data.typ !== "account" || !emailOk(data.email || "")) return null;
    if (!/^[0-9a-f]{64}$/.test(data.hwid || "")) return null;
    if (typeof data.exp !== "number" || data.exp <= Date.now()) return null;
    return { email: data.email, hwid: data.hwid, exp: data.exp };
  } catch {
    return null;
  }
}

// Validación común de cuenta/acceso: versión, firma, HWID y control.
async function validateDevice(payload) {
  const versionCode = payload ? payload.versionCode : null;
  if (!Number.isInteger(versionCode) || versionCode < 1 || versionCode > 100000)
    return { error: { code: 400, body: { ok: false, error: "bad_version" } } };
  if (!sigOk(payload.sig))
    return { error: { code: 403, body: { ok: false, error: "bad_signature" } } };
  const hwid = typeof payload.hwid === "string" ? payload.hwid.toLowerCase() : "";
  if (!/^[0-9a-f]{64}$/.test(hwid))
    return { error: { code: 400, body: { ok: false, error: "bad_hwid", message: "Dispositivo no válido." } } };
  if (!ADMIN_SECRET)
    return { error: { code: 503, body: { ok: false, error: "storage_unavailable" } } };
  const control = await readControl();
  if (control.kill || versionCode < control.minVersion)
    return { error: { code: 403, body: { ok: false, error: "blocked", ...control } } };
  const model = str(payload.model, 60).replace(/[<>"']/g, "");
  return { versionCode, hwid, model };
}

async function handleAccountRegister(payload) {
  const v = await validateDevice(payload);
  if (v.error) return v.error;
  const email = normalizeEmail(payload.email);
  const password = typeof payload.password === "string" ? payload.password : "";
  if (!emailOk(email))
    return { code: 400, body: { ok: false, error: "bad_email", message: "Escribe un correo válido, ejemplo: tu.correo@gmail.com" } };
  if (password.length < 6 || password.length > 128)
    return { code: 400, body: { ok: false, error: "bad_password", message: "La contraseña necesita al menos 6 caracteres." } };
  const accounts = await readAccounts();
  if (accounts[email])
    return { code: 409, body: { ok: false, error: "cuenta_existe", message: "Ese correo ya tiene cuenta. Entra con tu contraseña." } };
  const existing = findAccountByHwid(accounts, v.hwid);
  if (existing)
    return { code: 409, body: { ok: false, error: "ya_tienes_cuenta", message: "Ya tienes una cuenta en este teléfono (" + maskEmail(existing) + "). Usa tu mismo correo electrónico." } };
  const now = Math.floor(Date.now() / 1000);
  const salt = crypto.randomBytes(16).toString("hex");
  accounts[email] = {
    salt,
    hash: accountHash(salt, password),
    hwid: v.hwid,
    plan: "free",
    model: v.model,
    createdAt: now,
    lastSeen: now,
  };
  if (!(await saveAccounts(accounts)))
    return { code: 503, body: { ok: false, error: "storage_unavailable", message: "El servidor no pudo crear la cuenta, intenta luego." } };
  const { token, exp } = makeAccountToken(email, v.hwid);
  return { code: 200, body: { ok: true, accountToken: token, exp, email, plan: "free" } };
}

async function handleAccountLogin(payload) {
  const v = await validateDevice(payload);
  if (v.error) return v.error;
  const email = normalizeEmail(payload.email);
  const password = typeof payload.password === "string" ? payload.password : "";
  const accounts = await readAccounts();
  const account = accounts[email];
  if (!account || !accountPasswordOk(account, password))
    return { code: 403, body: { ok: false, error: "bad_credentials", message: "Correo o contraseña incorrectos." } };
  if (account.hwid !== v.hwid)
    return { code: 403, body: { ok: false, error: "cuenta_otro_telefono", message: "Esa cuenta ya está en otro teléfono. Solo una cuenta por teléfono: usa el teléfono donde la creaste." } };
  account.lastSeen = Math.floor(Date.now() / 1000);
  account.model = v.model;
  await saveAccounts(accounts);
  const { token, exp } = makeAccountToken(email, v.hwid);
  return { code: 200, body: { ok: true, accountToken: token, exp, email, plan: account.plan === "vip" ? "vip" : "free" } };
}

// Valida el token de cuenta guardado en el teléfono contra el registro.
async function resolveAccount(accountToken, hwid) {
  const td = accountTokenData(accountToken);
  if (!td || td.hwid !== hwid) return null;
  const accounts = await readAccounts();
  const account = accounts[td.email];
  if (!account || account.hwid !== hwid) return null;
  return { email: td.email, account, accounts };
}

async function handleAccountMe(payload) {
  const v = await validateDevice(payload);
  if (v.error) return v.error;
  const resolved = await resolveAccount(payload.accountToken, v.hwid);
  if (!resolved)
    return { code: 401, body: { ok: false, error: "bad_account", message: "Tu sesión ya no es válida. Entra con tu cuenta." } };
  resolved.account.lastSeen = Math.floor(Date.now() / 1000);
  await saveAccounts(resolved.accounts);
  const plan = resolved.account.plan === "vip" ? "vip" : "free";
  return { code: 200, body: {
    ok: true,
    email: resolved.email,
    plan,
    vipExpiresAt: plan === "vip" && Number.isInteger(resolved.account.vipExpiresAt) && resolved.account.vipExpiresAt > 0
      ? resolved.account.vipExpiresAt : 0,
    viaKey: plan === "vip" && resolved.account.viaKey === true,
  } };
}

// Acceso: el servidor verifica firma, control, cuenta, plan y (VIP)
// contraseña. FREE entra gratis; VIP solo con la contraseña correcta.
// El plan queda ligado a la cuenta.
async function handleAccess(payload) {
  const plan = payload ? payload.plan : null;
  if (plan !== "free" && plan !== "vip")
    return { code: 400, body: { ok: false, error: "bad_plan", message: "Elige FREE o VIP." } };
  const v = await validateDevice(payload);
  if (v.error) return v.error;
  // Sin cuenta válida no hay acceso: primero la cuenta, luego el plan.
  const resolved = await resolveAccount(payload.accountToken, v.hwid);
  if (!resolved)
    return { code: 401, body: { ok: false, error: "bad_account", message: "Primero entra con tu cuenta." } };
  let viaKey = false;
  let vipDays = 0;
  let vipDurationMinutes = 0;
  let vipMaxUsers = 0;
  let vipExpiresAt = 0;
  if (plan === "vip" && !(await vipPasswordOk(payload.password))) {
    // No es la contraseña compartida: probar key individual.
    const redeemed = await redeemVipKey(payload.password, resolved.email, v.hwid);
    if (!redeemed)
      return { code: 403, body: { ok: false, error: "bad_password", message: "Contraseña VIP incorrecta." } };
    if (redeemed.error === "key_inactiva")
      return { code: 403, body: { ok: false, error: "key_inactiva", message: "Esa key ya no está activa." } };
    if (redeemed.error === "key_agotada")
      return { code: 403, body: { ok: false, error: "key_agotada", message: "Esa key ya alcanzó su límite de usuarios." } };
    if (redeemed.error === "key_vencida")
      return { code: 403, body: { ok: false, error: "key_vencida", message: "Tu key VIP ya venció." } };
    if (redeemed.error)
      return { code: 503, body: { ok: false, error: "storage_unavailable", message: "El servidor no pudo canjear la key, intenta luego." } };
    viaKey = true;
    vipDurationMinutes = Number.isInteger(redeemed.durationMinutes) ? redeemed.durationMinutes : 0;
    vipDays = Math.floor(vipDurationMinutes / (24 * 60));
    vipMaxUsers = Number.isInteger(redeemed.maxUsers) ? redeemed.maxUsers : 0;
    vipExpiresAt = Number.isInteger(redeemed.expiresAt) && redeemed.expiresAt > 0
      ? redeemed.expiresAt : 0;
  }
  // El plan queda ligado a la cuenta, con su vencimiento VIP
  // (0 = sin vencimiento; en FREE siempre 0).
  resolved.account.plan = plan;
  resolved.account.vipExpiresAt = plan === "vip" ? vipExpiresAt : 0;
  resolved.account.viaKey = plan === "vip" && viaKey;
  resolved.account.lastSeen = Math.floor(Date.now() / 1000);
  resolved.account.model = v.model;
  await saveAccounts(resolved.accounts);
  await registerDevice(v.hwid, plan, v.model, v.versionCode);
  const { token, exp } = makeToken(v.versionCode, plan, v.hwid);
  return { code: 200, body: { ok: true, token, exp, plan, email: resolved.email, viaKey, vipDays, vipDurationMinutes, vipMaxUsers, vipExpiresAt } };
}

// Actualización parcial del control con validación estricta.
async function handleAdminControl(payload) {
  const bad = (error, message) => ({ code: 400, body: { ok: false, error, message } });
  const next = await readControl();
  if ("kill" in payload) {
    if (typeof payload.kill !== "boolean") return bad("bad_kill", "kill debe ser true o false.");
    next.kill = payload.kill;
  }
  for (const field of ["minVersion", "latestVersion"]) {
    if (field in payload) {
      const v = payload[field];
      if (!Number.isInteger(v) || v < 1 || v > 100000)
        return bad("bad_version", field + " debe ser un entero mayor o igual a 1.");
      next[field] = v;
    }
  }
  if ("updateUrl" in payload) {
    if (typeof payload.updateUrl !== "string") return bad("bad_url", "updateUrl debe ser texto.");
    const u = payload.updateUrl.trim();
    if (u !== "" && !validHttpsUrl(u))
      return bad("bad_url", "updateUrl debe ser vacío o una URL https:// válida.");
    next.updateUrl = u;
  }
  if ("title" in payload) {
    const t = str(payload.title, 80);
    if (!t || hasHtml(t)) return bad("bad_title", "Título inválido: corto y sin HTML.");
    next.title = t;
  }
  if ("message" in payload) {
    const m = str(payload.message, 300);
    if (!m || hasHtml(m)) return bad("bad_message", "Mensaje inválido: corto y sin HTML.");
    next.message = m;
  }
  const saved = await configSet("hub_control", JSON.stringify(next));
  if (!saved)
    return { code: 503, body: { ok: false, error: "storage_unavailable", message: "El servidor no pudo guardar el control." } };
  return { code: 200, body: { ok: true, ...next } };
}

function cleanApp(a) {
  if (!a || typeof a !== "object") return null;
  const name = str(a.name, 60);
  const category = str(a.category, 10);
  if (!name || !CATEGORIES.includes(category)) return null;
  const downloadUrl = str(a.downloadUrl, 500);
  if (downloadUrl && !downloadUrl.startsWith("https://")) return null;
  return {
    id: str(a.id, 60) || crypto.createHash("sha1").update(name + category).digest("hex").slice(0, 12),
    name,
    category,
    version: str(a.version, 20) || "1.0",
    description: str(a.description, 600),
    author: str(a.author, 40) || "Anónimo",
    size: typeof a.size === "number" && a.size >= 0 ? Math.floor(a.size) : 0,
    sizeText: str(a.sizeText, 30),
    downloadUrl,
    icon: str(a.icon, 8) || (category === "bots" ? "🤖" : category === "local" ? "🎮" : "🌐"),
    platform: a.platform === "telegram" ? "telegram" : a.platform === "whatsapp" ? "whatsapp" : "",
    plan: a.plan === "vip" ? "vip" : "free",
    ...(a.note ? { note: str(a.note, 80) } : {}),
  };
}

async function readPublished() {
  const raw = await configGet("hub_catalog");
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) return parsed.map(cleanApp).filter(Boolean);
  } catch {}
  return [];
}

async function readHidden() {
  const raw = await configGet("hub_hidden");
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) return parsed.filter((x) => typeof x === "string").slice(0, 200);
  } catch {}
  return [];
}

// Ediciones del admin sobre entradas de la semilla: la semilla vive
// en código, así que sus cambios se guardan como override por id en
// Supabase config hub_catalog_overrides y se aplican al leer.
async function readOverrides() {
  const raw = await configGet("hub_catalog_overrides");
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed;
  } catch {}
  return {};
}

// Catálogo completo: semilla (menos ocultos, con overrides del
// admin) + publicados desde VEXEL ADMIN (hub_catalog en Supabase).
// Cada entrada lleva source para que el admin sepa cuáles son de
// ejemplo.
async function mergedCatalog() {
  const [published, hidden, overrides] = await Promise.all([
    readPublished(), readHidden(), readOverrides(),
  ]);
  const hiddenSet = new Set(hidden);
  const seed = SEED.map(cleanApp).filter(Boolean)
    .filter((a) => !hiddenSet.has(a.id))
    .map((a) => {
      const ov = overrides[a.id];
      const merged = ov && typeof ov === "object"
        ? cleanApp({ ...a, ...ov, id: a.id }) : null;
      return { ...(merged || a), source: "seed" };
    });
  const seen = new Set(seed.map((a) => a.id));
  const extra = published.filter((a) => !seen.has(a.id) && !hiddenSet.has(a.id))
    .map((a) => ({ ...a, source: "published" }));
  return [...seed, ...extra];
}

// ---- Foto, likes y comentarios (X-DRIVE) ----
// La foto vive APARTE del catálogo: Supabase config hub_photos
// {entryId:{b64,mime,hash}}. Likes/comentarios en hub_social
// {likes:{appId:[correo...]}, comments:{appId:[{id,accountKey,
// author,text,createdAt}]}}; la identidad siempre es el correo de
// la cuenta verificada, nunca un correo mandado por el cliente.
// Lectura-modificación-escritura como el resto del proyecto.
const MAX_PHOTO_BYTES = 500 * 1024;
const MAX_COMMENTS_STORED = 1000;
const COMMENTS_RETURNED = 200;
const COMMENT_MAX_CHARS = 20;
const COMMENTS_PER_MINUTE = 3;

// Valida una foto en base64 (sin prefijo data:): tamaño decodificado
// máx 500 KB y magic bytes de JPEG, PNG o WebP. Devuelve
// {b64 canónico, mime, hash} o {error: mensaje}.
function decodePhoto(photoBase64) {
  if (typeof photoBase64 !== "string")
    return { error: "La foto debe venir en base64." };
  const b64 = photoBase64.trim();
  if (/^data:/i.test(b64))
    return { error: "La foto va en base64 sin prefijo data:." };
  if (!b64 || b64.length > Math.ceil(MAX_PHOTO_BYTES / 3) * 4 + 4 ||
      !/^[A-Za-z0-9+/]+={0,2}$/.test(b64))
    return { error: "La foto no es base64 válido o pasa de 500 KB." };
  const buf = Buffer.from(b64, "base64");
  if (!buf.length || buf.length > MAX_PHOTO_BYTES)
    return { error: "La foto pasa de 500 KB." };
  let mime = "";
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff)
    mime = "image/jpeg";
  else if (buf.length >= 8 && buf[0] === 0x89 && buf[1] === 0x50 &&
      buf[2] === 0x4e && buf[3] === 0x47 && buf[4] === 0x0d &&
      buf[5] === 0x0a && buf[6] === 0x1a && buf[7] === 0x0a)
    mime = "image/png";
  else if (buf.length >= 12 && buf.toString("ascii", 0, 4) === "RIFF" &&
      buf.toString("ascii", 8, 12) === "WEBP")
    mime = "image/webp";
  if (!mime)
    return { error: "La foto debe ser JPEG, PNG o WebP." };
  return {
    b64: buf.toString("base64"),
    mime,
    hash: crypto.createHash("sha256").update(buf).digest("hex"),
  };
}

async function readPhotos() {
  const raw = await configGet("hub_photos");
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed;
  } catch {}
  return {};
}

async function readSocial() {
  const raw = await configGet("hub_social");
  const empty = { likes: {}, comments: {} };
  if (!raw) return empty;
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return {
        likes: parsed.likes && typeof parsed.likes === "object" && !Array.isArray(parsed.likes)
          ? parsed.likes : {},
        comments: parsed.comments && typeof parsed.comments === "object" && !Array.isArray(parsed.comments)
          ? parsed.comments : {},
      };
    }
  } catch {}
  return empty;
}

function saveSocial(social) {
  return configSet("hub_social", JSON.stringify(social));
}

// Identidad desde el header x-account-token opcional: el token lleva
// correo + HWID firmados y se verifica contra el registro de
// cuentas, igual que en los endpoints de cuenta. Sin token válido
// devuelve null (likedByMe/mine salen false, sin error).
async function resolveAccountByToken(accountToken) {
  const td = accountTokenData(accountToken);
  if (!td) return null;
  return resolveAccount(accountToken, td.hwid);
}

// Agrega photoUrl/likes/likedByMe/commentsCount a cada entrada.
// Entradas viejas sin foto ni social salen con "", 0, false, 0.
async function decorateApps(apps, email) {
  const [photos, social] = await Promise.all([readPhotos(), readSocial()]);
  return apps.map((a) => {
    const ph = photos[a.id];
    const likesArr = Array.isArray(social.likes[a.id]) ? social.likes[a.id] : [];
    const comments = Array.isArray(social.comments[a.id]) ? social.comments[a.id] : [];
    return {
      ...a,
      photoUrl: ph && typeof ph.hash === "string" && ph.hash
        ? "/hub/photo?id=" + encodeURIComponent(a.id) + "&v=" + ph.hash.slice(0, 8)
        : "",
      likes: likesArr.length,
      likedByMe: !!email && likesArr.includes(email),
      commentsCount: comments.length,
    };
  });
}

async function appExists(appId) {
  const apps = await mergedCatalog();
  return apps.some((a) => a.id === appId);
}

// Al eliminar una entrada se borran también su foto, likes,
// comentarios y override de semilla (best-effort por pieza).
async function cleanupEntryData(id) {
  const photos = await readPhotos();
  if (photos[id]) {
    delete photos[id];
    await configSet("hub_photos", JSON.stringify(photos));
  }
  const social = await readSocial();
  if (social.likes[id] || social.comments[id]) {
    delete social.likes[id];
    delete social.comments[id];
    await saveSocial(social);
  }
  const overrides = await readOverrides();
  if (overrides[id]) {
    delete overrides[id];
    await configSet("hub_catalog_overrides", JSON.stringify(overrides));
  }
}

function catalogCounts(apps) {
  const bots = apps.filter((a) => a.category === "bots");
  return {
    free: bots.filter((a) => a.plan !== "vip").length,
    vip: bots.filter((a) => a.plan === "vip").length,
    whatsapp: bots.filter((a) => a.platform === "whatsapp").length,
    telegram: bots.filter((a) => a.platform === "telegram").length,
  };
}

async function handleCatalog(plan, email) {
  const apps = await decorateApps(await mergedCatalog(), email || null);
  return { code: 200, body: { ok: true, plan: plan === "vip" ? "vip" : "free", apps, counts: catalogCounts(apps) } };
}

// ---- Admin de catálogo (VEXEL ADMIN): publicar/quitar directo ----
// Solo con x-admin-secret. Validación igual de estricta que publish.
async function handleAdminCatalogList() {
  const apps = await decorateApps(await mergedCatalog(), null);
  const control = await readControl();
  return { code: 200, body: { ok: true, apps, counts: catalogCounts(apps), control } };
}

async function handleAdminCatalogCreate(payload) {
  const bad = (error, message) => ({ code: 400, body: { ok: false, error, message } });
  const name = str(payload.name, 60);
  const category = str(payload.category || payload.section, 10);
  const platform = str(payload.platform, 10) || "none";
  const plan = str(payload.plan, 10) || "free";
  const description = str(payload.description, 600);
  const version = str(payload.version, 20) || "1.0";
  const author = str(payload.author, 40) || "VEXEL APPS";
  const sizeText = str(payload.sizeText, 30) ||
    (typeof payload.size === "string" ? str(payload.size, 30) : "");
  const size = typeof payload.size === "number" && payload.size >= 0
    ? Math.floor(payload.size) : 0;
  const downloadUrl = str(payload.downloadUrl || payload.url, 500);
  if (name.length < 3) return bad("bad_name", "El nombre necesita al menos 3 letras.");
  if (!CATEGORIES.includes(category)) return bad("bad_category", "Categoría inválida: bots, local u online.");
  if (!["whatsapp", "telegram", "none"].includes(platform)) return bad("bad_platform", "Plataforma inválida.");
  if (category === "bots" && platform === "none") return bad("bad_platform", "Un bot necesita plataforma: WhatsApp o Telegram.");
  if (!["free", "vip"].includes(plan)) return bad("bad_plan", "Plan inválido: free o vip.");
  if (description.length < 10) return bad("bad_description", "La descripción necesita al menos 10 letras.");
  if (!/^[0-9][0-9A-Za-z.\-]{0,19}$/.test(version)) return bad("bad_version", "Versión inválida, ejemplo: 1.0");
  if (downloadUrl !== "" && !validHttpsUrl(downloadUrl))
    return bad("bad_url", "La URL debe ser vacía o https:// válida, sin javascript: ni data:.");
  if ([name, description, author, sizeText, downloadUrl].some(hasHtml))
    return bad("bad_content", "Sin HTML ni códigos raros en los textos.");
  // Foto opcional: se valida antes de guardar nada.
  let photo = null;
  if (payload.photoBase64 !== undefined && payload.photoBase64 !== null &&
      payload.photoBase64 !== "") {
    photo = decodePhoto(payload.photoBase64);
    if (photo.error) return bad("bad_photo", photo.error);
  }
  const published = await readPublished();
  if (published.length >= 200) return { code: 429, body: { ok: false, error: "catalog_full", message: "Catálogo lleno." } };
  if (published.some((a) => a.name.toLowerCase() === name.toLowerCase() && a.category === category))
    return { code: 409, body: { ok: false, error: "duplicate", message: "Ya hay una entrada con ese nombre en esa sesión." } };
  const entry = cleanApp({
    id: "pub-" + crypto.randomBytes(6).toString("hex"),
    name, category, platform: platform === "none" ? "" : platform, plan,
    description, version, author, size, sizeText, downloadUrl,
    icon: category === "bots" ? (plan === "vip" ? "👑" : "🤖") : category === "local" ? "🎮" : "🌐",
    ...(downloadUrl ? {} : { note: "Próximamente" }),
  });
  published.push(entry);
  if (!(await configSet("hub_catalog", JSON.stringify(published))))
    return { code: 503, body: { ok: false, error: "storage_unavailable", message: "El servidor no pudo guardar." } };
  if (photo) {
    const photos = await readPhotos();
    photos[entry.id] = { b64: photo.b64, mime: photo.mime, hash: photo.hash };
    if (!(await configSet("hub_photos", JSON.stringify(photos)))) {
      // Sin foto no se queda la entrada a medias: se revierte.
      const rollback = (await readPublished()).filter((a) => a.id !== entry.id);
      await configSet("hub_catalog", JSON.stringify(rollback));
      return { code: 503, body: { ok: false, error: "storage_unavailable", message: "El servidor no pudo guardar la foto." } };
    }
  }
  const apps = await decorateApps(await mergedCatalog(), null);
  const decorated = apps.find((a) => a.id === entry.id) || { ...entry, source: "published" };
  return { code: 200, body: { ok: true, entry: decorated, apps, counts: catalogCounts(apps) } };
}

// Editar una entrada (publicada o de la semilla vía override).
// Campos opcionales: name, version, description, author, size
// (número = bytes, texto = sizeText), url/downloadUrl, plan,
// section/category, platform y photoBase64 (null o "" quita la
// foto, ausente la deja). Devuelve la entry actualizada.
async function handleAdminCatalogUpdate(payload) {
  const bad = (error, message) => ({ code: 400, body: { ok: false, error, message } });
  const id = str(payload.id, 60);
  if (!id) return bad("bad_id", "Falta el id de la entrada.");
  const fields = {};
  if ("name" in payload) {
    const name = str(payload.name, 60);
    if (name.length < 3) return bad("bad_name", "El nombre necesita al menos 3 letras.");
    if (hasHtml(name)) return bad("bad_content", "Sin HTML ni códigos raros en los textos.");
    fields.name = name;
  }
  if ("version" in payload) {
    const version = str(payload.version, 20);
    if (!/^[0-9][0-9A-Za-z.\-]{0,19}$/.test(version))
      return bad("bad_version", "Versión inválida, ejemplo: 1.0");
    fields.version = version;
  }
  if ("description" in payload) {
    const description = str(payload.description, 600);
    if (description.length < 10)
      return bad("bad_description", "La descripción necesita al menos 10 letras.");
    if (hasHtml(description)) return bad("bad_content", "Sin HTML ni códigos raros en los textos.");
    fields.description = description;
  }
  if ("author" in payload) {
    const author = str(payload.author, 40);
    if (!author) return bad("bad_author", "El autor no puede quedar vacío.");
    if (hasHtml(author)) return bad("bad_content", "Sin HTML ni códigos raros en los textos.");
    fields.author = author;
  }
  if ("size" in payload) {
    if (typeof payload.size === "number" && payload.size >= 0)
      fields.size = Math.floor(payload.size);
    else if (typeof payload.size === "string" && !hasHtml(payload.size))
      fields.sizeText = str(payload.size, 30);
    else return bad("bad_size", "El tamaño debe ser un número de bytes o un texto corto.");
  }
  if ("sizeText" in payload) {
    const sizeText = str(payload.sizeText, 30);
    if (hasHtml(sizeText)) return bad("bad_content", "Sin HTML ni códigos raros en los textos.");
    fields.sizeText = sizeText;
  }
  if ("url" in payload || "downloadUrl" in payload) {
    const downloadUrl = str("url" in payload ? payload.url : payload.downloadUrl, 500);
    if (downloadUrl !== "" && !validHttpsUrl(downloadUrl))
      return bad("bad_url", "La URL debe ser vacía o https:// válida, sin javascript: ni data:.");
    fields.downloadUrl = downloadUrl;
    fields.note = downloadUrl ? "" : "Próximamente";
  }
  if ("plan" in payload) {
    const plan = str(payload.plan, 10);
    if (!["free", "vip"].includes(plan)) return bad("bad_plan", "Plan inválido: free o vip.");
    fields.plan = plan;
  }
  if ("section" in payload || "category" in payload) {
    const category = str("section" in payload ? payload.section : payload.category, 10);
    if (!CATEGORIES.includes(category))
      return bad("bad_category", "Categoría inválida: bots, local u online.");
    fields.category = category;
  }
  if ("platform" in payload) {
    const platform = str(payload.platform, 10) || "none";
    if (!["whatsapp", "telegram", "none"].includes(platform))
      return bad("bad_platform", "Plataforma inválida.");
    fields.platform = platform === "none" ? "" : platform;
  }
  // Foto: ausente = dejar, null/"" = quitar, texto = reemplazar.
  let photo = null;
  let removePhoto = false;
  if ("photoBase64" in payload) {
    if (payload.photoBase64 === null || payload.photoBase64 === "") {
      removePhoto = true;
    } else {
      photo = decodePhoto(payload.photoBase64);
      if (photo.error) return bad("bad_photo", photo.error);
    }
  }

  const published = await readPublished();
  const idx = published.findIndex((a) => a.id === id);
  const seedEntry = idx < 0 ? SEED.map(cleanApp).filter(Boolean).find((a) => a.id === id) : null;
  if (idx < 0 && !seedEntry)
    return { code: 404, body: { ok: false, error: "not_found", message: "Esa entrada ya no existe." } };
  const all = await mergedCatalog();
  // Estado actual ya con override aplicado (si es de la semilla).
  const current = all.find((a) => a.id === id) ||
    (idx >= 0 ? published[idx] : seedEntry);
  const candidate = cleanApp({ ...current, ...fields, id });
  if (!candidate) return bad("bad_entry", "La entrada quedaría inválida.");
  if (candidate.category === "bots" && !candidate.platform)
    return bad("bad_platform", "Un bot necesita plataforma: WhatsApp o Telegram.");
  if (all.some((a) => a.id !== id &&
      a.name.toLowerCase() === candidate.name.toLowerCase() &&
      a.category === candidate.category))
    return { code: 409, body: { ok: false, error: "duplicate", message: "Ya hay una entrada con ese nombre en esa sesión." } };

  if (idx >= 0) {
    published[idx] = candidate;
    if (!(await configSet("hub_catalog", JSON.stringify(published))))
      return { code: 503, body: { ok: false, error: "storage_unavailable", message: "El servidor no pudo guardar." } };
  } else {
    const overrides = await readOverrides();
    overrides[id] = { ...(overrides[id] || {}), ...fields };
    if (!(await configSet("hub_catalog_overrides", JSON.stringify(overrides))))
      return { code: 503, body: { ok: false, error: "storage_unavailable", message: "El servidor no pudo guardar." } };
  }
  if (photo || removePhoto) {
    const photos = await readPhotos();
    if (removePhoto) delete photos[id];
    else photos[id] = { b64: photo.b64, mime: photo.mime, hash: photo.hash };
    if (!(await configSet("hub_photos", JSON.stringify(photos))))
      return { code: 503, body: { ok: false, error: "storage_unavailable", message: "La entrada se guardó, pero el servidor no pudo guardar la foto." } };
  }
  const apps = await decorateApps(await mergedCatalog(), null);
  const entry = apps.find((a) => a.id === id) || candidate;
  return { code: 200, body: { ok: true, entry, apps, counts: catalogCounts(apps) } };
}

async function handleAdminCatalogDelete(id) {
  const cleanId = str(id, 60);
  if (!cleanId) return { code: 400, body: { ok: false, error: "bad_id", message: "Falta el id." } };
  const published = await readPublished();
  const idx = published.findIndex((a) => a.id === cleanId);
  if (idx >= 0) {
    published.splice(idx, 1);
    if (!(await configSet("hub_catalog", JSON.stringify(published))))
      return { code: 503, body: { ok: false, error: "storage_unavailable", message: "El servidor no pudo guardar." } };
  } else if (SEED.some((a) => a.id === cleanId)) {
    // Ejemplo de la semilla: se oculta guardando su id en hub_hidden.
    const hidden = await readHidden();
    if (!hidden.includes(cleanId)) {
      hidden.push(cleanId);
      if (!(await configSet("hub_hidden", JSON.stringify(hidden.slice(0, 200)))))
        return { code: 503, body: { ok: false, error: "storage_unavailable", message: "El servidor no pudo guardar." } };
    }
  } else {
    return { code: 404, body: { ok: false, error: "not_found", message: "Esa entrada ya no existe." } };
  }
  // Con la entrada se van su foto, likes, comentarios y override.
  await cleanupEntryData(cleanId);
  const apps = await decorateApps(await mergedCatalog(), null);
  return { code: 200, body: { ok: true, removed: cleanId, apps, counts: catalogCounts(apps) } };
}

// ---- Like y comentarios de usuarios ----
// Misma verificación que los demás endpoints de cuenta: firma del
// APK, versión/control, HWID y token de cuenta de ese teléfono.
async function resolveSocialUser(payload) {
  const v = await validateDevice(payload);
  if (v.error) return v;
  const resolved = await resolveAccount(payload.accountToken, v.hwid);
  if (!resolved)
    return { error: { code: 401, body: { ok: false, error: "bad_account", message: "Primero entra con tu cuenta." } } };
  return { ...v, email: resolved.email };
}

// UN like por cuenta: si ya dio like lo quita, si no lo pone.
async function handleLike(payload) {
  const user = await resolveSocialUser(payload);
  if (user.error) return user.error;
  const appId = str(payload.appId, 60);
  if (!appId)
    return { code: 400, body: { ok: false, error: "bad_app", message: "Falta la app." } };
  if (!(await appExists(appId)))
    return { code: 404, body: { ok: false, error: "app_no_existe", message: "Esa app ya no existe." } };
  const social = await readSocial();
  const arr = Array.isArray(social.likes[appId]) ? social.likes[appId] : [];
  const at = arr.indexOf(user.email);
  let liked;
  if (at >= 0) {
    arr.splice(at, 1);
    liked = false;
  } else {
    arr.push(user.email);
    liked = true;
  }
  social.likes[appId] = arr;
  if (!(await saveSocial(social)))
    return { code: 503, body: { ok: false, error: "storage_unavailable", message: "El servidor no pudo guardar tu like." } };
  return { code: 200, body: { ok: true, likes: arr.length, liked } };
}

function publicComment(c, email) {
  return {
    id: c.id,
    author: maskEmail(c.author || c.accountKey || ""),
    text: c.text,
    createdAt: c.createdAt,
    mine: !!email && c.accountKey === email,
  };
}

async function handleCommentsList(appId, email) {
  const cleanId = str(appId, 60);
  if (!cleanId)
    return { code: 400, body: { ok: false, error: "bad_app", message: "Falta la app." } };
  if (!(await appExists(cleanId)))
    return { code: 404, body: { ok: false, error: "app_no_existe", message: "Esa app ya no existe." } };
  const social = await readSocial();
  const comments = Array.isArray(social.comments[cleanId]) ? social.comments[cleanId] : [];
  return {
    code: 200,
    body: {
      ok: true,
      appId: cleanId,
      comments: comments.slice(-COMMENTS_RETURNED).map((c) => publicComment(c, email)),
    },
  };
}

async function handleCommentCreate(payload) {
  const user = await resolveSocialUser(payload);
  if (user.error) return user.error;
  const appId = str(payload.appId, 60);
  if (!appId)
    return { code: 400, body: { ok: false, error: "bad_app", message: "Falta la app." } };
  const text = typeof payload.text === "string" ? payload.text.trim() : "";
  if (!text)
    return { code: 400, body: { ok: false, error: "bad_text", message: "Escribe un comentario." } };
  if (text.length > COMMENT_MAX_CHARS)
    return { code: 400, body: { ok: false, error: "text_too_long", message: "El comentario pasa de " + COMMENT_MAX_CHARS + " caracteres." } };
  if (/[<>]/.test(text))
    return { code: 400, body: { ok: false, error: "bad_text", message: "Sin HTML en los comentarios." } };
  if (!(await appExists(appId)))
    return { code: 404, body: { ok: false, error: "app_no_existe", message: "Esa app ya no existe." } };
  const social = await readSocial();
  // Un solo comentario por cuenta por entrada: si ya tiene uno en
  // esta entrada, primero tiene que borrarlo para escribir otro.
  const existingList = Array.isArray(social.comments[appId]) ? social.comments[appId] : [];
  if (existingList.some((c) => c && c.accountKey === user.email))
    return { code: 409, body: { ok: false, error: "ya_comentaste", message: "Solo puedes dejar 1 comentario por entrada. Borra el tuyo si quieres escribir otro." } };
  // Anti-spam por cuenta en todas las apps, desde lo guardado
  // (vale entre instancias serverless, no solo en memoria).
  const now = Math.floor(Date.now() / 1000);
  let recent = 0;
  for (const list of Object.values(social.comments)) {
    if (!Array.isArray(list)) continue;
    for (const c of list) {
      if (c && c.accountKey === user.email && c.createdAt > now - 60) recent++;
    }
  }
  if (recent >= COMMENTS_PER_MINUTE)
    return { code: 429, body: { ok: false, error: "rate_limited", message: "Vas muy rápido: máximo " + COMMENTS_PER_MINUTE + " comentarios por minuto. Espera un poco." } };
  const comment = {
    id: crypto.randomBytes(6).toString("hex"),
    accountKey: user.email,
    author: user.email,
    text,
    createdAt: now,
  };
  const list = Array.isArray(social.comments[appId]) ? social.comments[appId] : [];
  list.push(comment);
  social.comments[appId] = list.slice(-MAX_COMMENTS_STORED);
  if (!(await saveSocial(social)))
    return { code: 503, body: { ok: false, error: "storage_unavailable", message: "El servidor no pudo guardar tu comentario." } };
  return {
    code: 200,
    body: {
      ok: true,
      comment: publicComment(comment, user.email),
      commentsCount: social.comments[appId].length,
    },
  };
}

async function handleCommentDelete(payload) {
  const user = await resolveSocialUser(payload);
  if (user.error) return user.error;
  const appId = str(payload.appId, 60);
  const commentId = str(payload.commentId, 60);
  if (!appId || !commentId)
    return { code: 400, body: { ok: false, error: "bad_id", message: "Falta la app o el comentario." } };
  const social = await readSocial();
  const list = Array.isArray(social.comments[appId]) ? social.comments[appId] : [];
  const idx = list.findIndex((c) => c && c.id === commentId);
  if (idx < 0)
    return { code: 404, body: { ok: false, error: "comment_no_existe", message: "Ese comentario ya no existe." } };
  if (list[idx].accountKey !== user.email)
    return { code: 403, body: { ok: false, error: "not_yours", message: "Solo puedes borrar tus propios comentarios." } };
  list.splice(idx, 1);
  social.comments[appId] = list;
  if (!(await saveSocial(social)))
    return { code: 503, body: { ok: false, error: "storage_unavailable", message: "El servidor no pudo borrar el comentario." } };
  return { code: 200, body: { ok: true, deleted: commentId, commentsCount: list.length } };
}

// Moderación admin: autor sin enmascarar.
async function handleAdminCommentsList(appId) {
  const cleanId = str(appId, 60);
  if (!cleanId)
    return { code: 400, body: { ok: false, error: "bad_app", message: "Falta la app." } };
  if (!(await appExists(cleanId)))
    return { code: 404, body: { ok: false, error: "app_no_existe", message: "Esa app ya no existe." } };
  const social = await readSocial();
  const comments = Array.isArray(social.comments[cleanId]) ? social.comments[cleanId] : [];
  return {
    code: 200,
    body: {
      ok: true,
      appId: cleanId,
      comments: comments.slice(-500).map((c) => ({
        id: c.id,
        author: c.author || c.accountKey || "",
        text: c.text,
        createdAt: c.createdAt,
        mine: false,
      })),
    },
  };
}

async function handleAdminCommentDelete(payload) {
  const appId = str(payload.appId, 60);
  const commentId = str(payload.commentId, 60);
  if (!appId || !commentId)
    return { code: 400, body: { ok: false, error: "bad_id", message: "Falta la app o el comentario." } };
  const social = await readSocial();
  const list = Array.isArray(social.comments[appId]) ? social.comments[appId] : [];
  const idx = list.findIndex((c) => c && c.id === commentId);
  if (idx < 0)
    return { code: 404, body: { ok: false, error: "comment_no_existe", message: "Ese comentario ya no existe." } };
  list.splice(idx, 1);
  social.comments[appId] = list;
  if (!(await saveSocial(social)))
    return { code: 503, body: { ok: false, error: "storage_unavailable", message: "El servidor no pudo borrar el comentario." } };
  return { code: 200, body: { ok: true, deleted: commentId, commentsCount: list.length } };
}

// ---- Anuncios por plan (FREE / de paga) ----
// En Supabase config hub_announcements va {free:{enabled,title,
// body}, vip:{...}}. Si no existe (o un campo viene raro) salen
// estos defaults exactos, sin guardar nada.
const ANNOUNCEMENT_DEFAULTS = {
  free: {
    enabled: true,
    title: "Plan FREE",
    body: "Con el plan FREE puedes generar una key de 7 horas cada 7 horas viendo 5 anuncios, usar los bots FREE y disfrutar funciones limitadas. Este plan incluye anuncios.",
  },
  vip: {
    enabled: true,
    title: "Plan de paga",
    body: "Tu plan de paga no tiene anuncios: tienes todas las funciones desbloqueadas y tu key sirve para todos los juegos.",
  },
};
const ANNOUNCEMENT_TITLE_MAX = 80;
const ANNOUNCEMENT_BODY_MAX = 400;

// Limpia un anuncio guardado: campo raro cae al default de su plan.
function cleanAnnouncement(raw, def) {
  const a = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  const title = typeof a.title === "string" ? a.title.trim() : "";
  const body = typeof a.body === "string" ? a.body.trim() : "";
  return {
    enabled: typeof a.enabled === "boolean" ? a.enabled : def.enabled,
    title: title && title.length <= ANNOUNCEMENT_TITLE_MAX && !hasHtml(title)
      ? title : def.title,
    body: body && body.length <= ANNOUNCEMENT_BODY_MAX && !hasHtml(body)
      ? body : def.body,
  };
}

async function readAnnouncements() {
  const raw = await configGet("hub_announcements");
  let parsed = null;
  if (raw) {
    try { parsed = JSON.parse(raw); } catch {}
  }
  const src = parsed && typeof parsed === "object" && !Array.isArray(parsed)
    ? parsed : {};
  return {
    free: cleanAnnouncement(src.free, ANNOUNCEMENT_DEFAULTS.free),
    vip: cleanAnnouncement(src.vip, ANNOUNCEMENT_DEFAULTS.vip),
  };
}

// Público: siempre devuelve AMBOS planes ({ok, free, vip}), pida
// el plan que pida la app con ?plan=free|vip.
async function handleAnnouncements() {
  const { free, vip } = await readAnnouncements();
  return { code: 200, body: { ok: true, free, vip } };
}

// Guardar desde el admin: acepta {free:{enabled,title,body},
// vip:{...}} completo o parcial (lo que no venga se queda como
// está). Título máx 80, cuerpo máx 400, sin HTML; enabled booleano.
async function handleAdminAnnouncementsSave(payload) {
  const bad = (error, message) => ({ code: 400, body: { ok: false, error, message } });
  if (!payload || typeof payload !== "object" || Array.isArray(payload))
    return bad("bad_announcements", "Datos inválidos.");
  if (payload.free === undefined && payload.vip === undefined)
    return bad("bad_announcements", "Manda free y/o vip con enabled, title y body.");
  const next = await readAnnouncements();
  for (const plan of ["free", "vip"]) {
    const raw = payload[plan];
    if (raw === undefined) continue;
    if (!raw || typeof raw !== "object" || Array.isArray(raw))
      return bad("bad_announcements", "El anuncio " + plan + " debe ser un objeto.");
    if (raw.enabled !== undefined) {
      if (typeof raw.enabled !== "boolean")
        return bad("bad_enabled", "enabled debe ser true o false.");
      next[plan].enabled = raw.enabled;
    }
    if (raw.title !== undefined) {
      const title = typeof raw.title === "string" ? raw.title.trim() : "";
      if (!title || title.length > ANNOUNCEMENT_TITLE_MAX || hasHtml(title))
        return bad("bad_title", "El título necesita de 1 a " + ANNOUNCEMENT_TITLE_MAX + " caracteres, sin HTML.");
      next[plan].title = title;
    }
    if (raw.body !== undefined) {
      const body = typeof raw.body === "string" ? raw.body.trim() : "";
      if (!body || body.length > ANNOUNCEMENT_BODY_MAX || hasHtml(body))
        return bad("bad_body", "El cuerpo necesita de 1 a " + ANNOUNCEMENT_BODY_MAX + " caracteres, sin HTML.");
      next[plan].body = body;
    }
  }
  if (!(await configSet("hub_announcements", JSON.stringify(next))))
    return { code: 503, body: { ok: false, error: "storage_unavailable", message: "El servidor no pudo guardar los anuncios." } };
  return { code: 200, body: { ok: true, free: next.free, vip: next.vip } };
}

// ---- Key gratis de 7 horas ----
// Una cada 7 horas por cuenta Y por HWID. El registro vive en
// Supabase config hub_free_keys {byEmail:{correo:{hash,createdAt}},
// byHwid:{hwid:{email,createdAt}}}; la key en sí se crea en hub_vip_keys
// (durationMinutes 420, maxUsers 1) y se canjea normal en
// /hub/access. En claro solo sale en esta respuesta.
const FREE_KEY_DURATION_MINUTES = 420;
const FREE_KEY_COOLDOWN_SECONDS = 7 * 60 * 60;

function freeKeyWaitMessage(retryAfterSeconds) {
  const totalMinutes = Math.max(1, Math.ceil(retryAfterSeconds / 60));
  const hours = Math.floor(totalMinutes / 60);
  const minutes = totalMinutes % 60;
  return "Podrás generar otra en " + hours + " h " + minutes + " min.";
}
function freeKeyCooldownResponse(lastCreatedAt, now) {
  const retryAfterSeconds = Math.max(0,
    Number(lastCreatedAt || 0) + FREE_KEY_COOLDOWN_SECONDS - now);
  if (!retryAfterSeconds) return null;
  return {
    code: 409,
    body: {
      ok: false, error: "key_gratis_en_espera",
      retryAfterSeconds,
      nextAvailableAt: now + retryAfterSeconds,
      message: freeKeyWaitMessage(retryAfterSeconds),
    },
  };
}

async function readFreeKeys() {
  const raw = await configGet("hub_free_keys");
  const empty = { byEmail: {}, byHwid: {} };
  if (!raw) return empty;
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return {
        byEmail: parsed.byEmail && typeof parsed.byEmail === "object" && !Array.isArray(parsed.byEmail)
          ? parsed.byEmail : {},
        byHwid: parsed.byHwid && typeof parsed.byHwid === "object" && !Array.isArray(parsed.byHwid)
          ? parsed.byHwid : {},
      };
    }
  } catch {}
  return empty;
}

// Misma verificación que like/comentarios: firma, versión/control,
// HWID y token de cuenta de ese teléfono.
async function handleFreeKey(payload) {
  const user = await resolveSocialUser(payload);
  if (user.error) return user.error;
  const registry = await readFreeKeys();
  const now0 = Math.floor(Date.now() / 1000);
  const hwidOwner = registry.byHwid[user.hwid];
  const hwidEmail = typeof hwidOwner === "string" ? hwidOwner
    : hwidOwner && typeof hwidOwner.email === "string" ? hwidOwner.email : "";
  const lastCreatedAt = Math.max(
    Number(registry.byEmail[user.email] && registry.byEmail[user.email].createdAt || 0),
    Number(hwidOwner && typeof hwidOwner === "object" && hwidOwner.createdAt || 0),
    Number(hwidEmail && registry.byEmail[hwidEmail] && registry.byEmail[hwidEmail].createdAt || 0));
  const cooldown = freeKeyCooldownResponse(lastCreatedAt, now0);
  if (cooldown) return cooldown;
  const keys = await readVipKeys();
  let key = newVipKey();
  while (keys[vipKeyHash(key)]) key = newVipKey();
  const hash = vipKeyHash(key);
  const now = Math.floor(Date.now() / 1000);
  keys[hash] = normalizeVipKey({
    id: crypto.randomBytes(4).toString("hex"),
    activa: true,
    durationMinutes: FREE_KEY_DURATION_MINUTES,
    maxUsers: 1,
    users: [],
    createdAt: now,
    freeTrial: true,
  });
  if (!(await saveVipKeys(keys)))
    return { code: 503, body: { ok: false, error: "storage_unavailable", message: "El servidor no pudo generar tu key gratis, intenta luego." } };
  registry.byEmail[user.email] = { hash, createdAt: now };
  registry.byHwid[user.hwid] = { email: user.email, createdAt: now };
  if (!(await configSet("hub_free_keys", JSON.stringify(registry)))) {
    // Sin registro no se queda la key suelta: se revierte.
    delete keys[hash];
    await saveVipKeys(keys);
    return { code: 503, body: { ok: false, error: "storage_unavailable", message: "El servidor no pudo generar tu key gratis, intenta luego." } };
  }
  return {
    code: 200,
    body: {
      ok: true,
      key,
      durationMinutes: FREE_KEY_DURATION_MINUTES,
      maxUsers: 1,
      message: "Tu key gratis de 7 horas está lista. Cópiala y canjéala en el plan VIP.",
    },
  };
}

// ---- Web pública X-DRIVE + key de 7 horas viendo un anuncio ----
// GET / lleva el meta de verificación de Monetag EXACTO en <head>.
// El flujo web NO promete pago por ver: abre el SmartLink en otra
// pestaña, espera 10 s por anuncio (el servidor lo exige con
// token firmado por paso) y genera una key de 7 horas, una cada
// 7 horas por persona.
const MONETAG_META = '<meta name="monetag" content="e4bca1e8f3cc2d0fb3ab4a37baee25ee">';
// Zona Vignette de Monetag (12527739), formato estándar documentado.
// Va en el <head> de las páginas públicas (/ y /generar-key).
const MONETAG_VIGNETTE =
  "<script>(function(s){s.dataset.zone='12527739',s.src='https://n6wxm.com/vignette.min.js'})([document.documentElement, document.body].filter(Boolean).pop().appendChild(document.createElement('script')))</script>";
// Service worker de verificación de Monetag, contenido EXACTO del
// archivo descargado del panel (sw.js en la raíz del repo, 156 bytes).
// Se sirve en GET /sw.js para el método «Uploading file».
const MONETAG_SW =
  "self.options = {\n" +
  '    "domain": "5gvci.com",\n' +
  '    "zoneId": 12527676\n' +
  "}\n" +
  'self.lary = ""\n' +
  "importScripts('https://5gvci.com/act/files/service-worker.min.js?r=sw')\n";
const AD_CONFIG_DEFAULTS = { smartlink: "https://uplcm.com/4/12527677" };
const WEB_KEY_WAIT_SECONDS = 10;
const WEB_KEY_TOTAL_STEPS = 5;
const WEB_KEY_TOKEN_MAX_SECONDS = 15 * 60;
const WEB_KEY_DURATION_MINUTES = 420;

async function readAdConfig() {
  const raw = await configGet("hub_ad_config");
  if (raw) {
    try {
      const parsed = JSON.parse(raw);
      const smartlink = parsed && typeof parsed.smartlink === "string"
        ? parsed.smartlink.trim() : "";
      if (validHttpsUrl(smartlink)) return { smartlink };
    } catch {}
  }
  return { ...AD_CONFIG_DEFAULTS };
}

async function handleAdminAdConfigSave(payload) {
  const smartlink = payload && typeof payload.smartlink === "string"
    ? payload.smartlink.trim() : "";
  if (!validHttpsUrl(smartlink))
    return { code: 400, body: { ok: false, error: "bad_smartlink", message: "El SmartLink debe ser una URL https válida." } };
  if (!(await configSet("hub_ad_config", JSON.stringify({ smartlink }))))
    return { code: 503, body: { ok: false, error: "storage_unavailable", message: "El servidor no pudo guardar la configuración." } };
  return { code: 200, body: { ok: true, smartlink } };
}

function webKeyIdentityHashes(email, hwid, ip) {
  const ipHash = crypto.createHash("sha256")
    .update("hub-web-key-id-v1|ip|" + String(ip || "?")).digest("hex");
  const id = crypto.createHash("sha256")
    .update("hub-web-key-id-v1|" + email + "|" + hwid).digest("hex");
  return { id, ip: ipHash, email, hwid };
}

function makeWebKeyToken(ids, step) {
  const payload = b64url(JSON.stringify({
    t: "webkey", id: ids.id, ip: ids.ip, email: ids.email, hwid: ids.hwid, step,
    iat: Math.floor(Date.now() / 1000),
    n: crypto.randomBytes(8).toString("hex"),
  }));
  const mac = b64url(crypto.createHmac("sha256", ADMIN_SECRET)
    .update("hub-web-key." + payload).digest());
  return payload + "." + mac;
}

function webKeyTokenData(token) {
  if (!ADMIN_SECRET || typeof token !== "string" || token.length > 1024) return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const expected = b64url(crypto.createHmac("sha256", ADMIN_SECRET)
    .update("hub-web-key." + parts[0]).digest());
  const a = Buffer.from(parts[1]); const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const data = JSON.parse(Buffer.from(
      parts[0].replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8"));
    if (data.t !== "webkey") return null;
    if (!/^[0-9a-f]{64}$/.test(data.id || "")) return null;
    if (!/^[0-9a-f]{64}$/.test(data.ip || "")) return null;
    if (!emailOk(data.email || "")) return null;
    if (!/^[0-9a-f]{64}$/.test(data.hwid || "")) return null;
    if (!Number.isInteger(data.step) || data.step < 0 || data.step > WEB_KEY_TOTAL_STEPS) return null;
    if (!Number.isInteger(data.iat) || data.iat <= 0) return null;
    return data;
  } catch { return null; }
}

async function readWebKeys() {
  const raw = await configGet("hub_web_keys");
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed;
  } catch {}
  return {};
}

// Una cada 7 horas por persona: identidad principal correo+HWID
// (firmada desde la app), IP solo respaldo. Cruza registro web,
// /hub/free-key y si ya tiene VIP/key activa sin vencer.
async function webKeyBlock(registry, ids) {
  const now = Math.floor(Date.now() / 1000);
  const free = await readFreeKeys();
  const hwidOwner = free.byHwid[ids.hwid];
  const lastCreatedAt = Math.max(
    Number(registry[ids.id] && registry[ids.id].createdAt || 0),
    Number(registry[ids.ip] && registry[ids.ip].createdAt || 0),
    Number(free.byEmail[ids.email] && free.byEmail[ids.email].createdAt || 0),
    Number(hwidOwner && typeof hwidOwner === "object" && hwidOwner.createdAt || 0));
  const cooldown = freeKeyCooldownResponse(lastCreatedAt, now);
  if (cooldown) return cooldown;
  const webExpiresAt = Math.max(
    Number(registry[ids.id] && registry[ids.id].expiresAt || 0),
    Number(registry[ids.ip] && registry[ids.ip].expiresAt || 0));
  const accounts = await readAccounts();
  const account = accounts[ids.email];
  const vipExpiresAt = account && account.plan === "vip" ? Number(account.vipExpiresAt || 0) : 0;
  const activeUntil = Math.max(webExpiresAt, vipExpiresAt);
  if (activeUntil > now) {
    const retryAfterSeconds = activeUntil - now;
    return { code: 409, body: { ok: false, error: "key_gratis_en_espera",
      retryAfterSeconds, nextAvailableAt: activeUntil,
      message: "Ya tienes una key activa. " + freeKeyWaitMessage(retryAfterSeconds) } };
  }
  return null;
}

async function handleWebKeyStart(payload, ip) {
  if (!ADMIN_SECRET)
    return { code: 503, body: { ok: false, error: "storage_unavailable", message: "El servidor no está listo, intenta luego." } };
  // Identidad firmada desde la app (token de cuenta): recargar,
  // otra pestaña o cambiar de IP/VPN no la pierde ni la salta.
  const resolved = await resolveAccountByToken(payload && payload.accountToken);
  if (!resolved)
    return { code: 401, body: { ok: false, error: "identidad_invalida",
      message: "Abre esta página desde el botón de la app X-DRIVE con tu cuenta." } };
  const ids = webKeyIdentityHashes(resolved.email, resolved.account.hwid, ip);
  const cooldown = await webKeyBlock(await readWebKeys(), ids);
  if (cooldown) return cooldown;
  const { smartlink } = await readAdConfig();
  return {
    code: 200,
    body: {
      ok: true,
      token: makeWebKeyToken(ids, 0),
      step: 0,
      totalSteps: WEB_KEY_TOTAL_STEPS,
      waitSeconds: WEB_KEY_WAIT_SECONDS,
      smartlink,
    },
  };
}

// Cada paso exige la espera mínima desde que se emitió el token del
// paso anterior (iat firmado): no se puede saltar la cuenta atrás.
async function handleWebKeyStep(payload) {
  const data = webKeyTokenData(payload && payload.token);
  if (!data)
    return { code: 401, body: { ok: false, error: "token_invalido", message: "Vuelve a empezar: toca Ver anuncio otra vez." } };
  if (data.step >= WEB_KEY_TOTAL_STEPS)
    return { code: 400, body: { ok: false, error: "pasos_completos", message: "Ya completaste los anuncios: genera tu key." } };
  const age = Math.floor(Date.now() / 1000) - data.iat;
  if (age < WEB_KEY_WAIT_SECONDS)
    return { code: 400, body: { ok: false, error: "espera", retryAfterSeconds: WEB_KEY_WAIT_SECONDS - age, message: "Espera a que termine la cuenta atrás." } };
  if (age > WEB_KEY_TOKEN_MAX_SECONDS)
    return { code: 400, body: { ok: false, error: "token_expirado", message: "Pasó mucho tiempo: vuelve a empezar." } };
  const cooldown = await webKeyBlock(await readWebKeys(), data);
  if (cooldown) return cooldown;
  const { smartlink } = await readAdConfig();
  const step = data.step + 1;
  return {
    code: 200,
    body: {
      ok: true,
      token: makeWebKeyToken(data, step),
      step,
      totalSteps: WEB_KEY_TOTAL_STEPS,
      waitSeconds: WEB_KEY_WAIT_SECONDS,
      smartlink,
    },
  };
}

async function handleWebKeyGenerate(payload) {
  const data = webKeyTokenData(payload && payload.token);
  if (!data)
    return { code: 401, body: { ok: false, error: "token_invalido", message: "Vuelve a empezar: toca Ver anuncio otra vez." } };
  if (data.step < WEB_KEY_TOTAL_STEPS)
    return { code: 400, body: { ok: false, error: "pasos_incompletos", step: data.step, totalSteps: WEB_KEY_TOTAL_STEPS, message: "Primero completa los " + WEB_KEY_TOTAL_STEPS + " anuncios." } };
  const now = Math.floor(Date.now() / 1000);
  if (now - data.iat > WEB_KEY_TOKEN_MAX_SECONDS)
    return { code: 400, body: { ok: false, error: "token_expirado", message: "Pasó mucho tiempo: vuelve a empezar." } };
  const registry = await readWebKeys();
  const cooldown = await webKeyBlock(registry, data);
  if (cooldown) return cooldown;
  const keys = await readVipKeys();
  let key = newVipKey();
  while (keys[vipKeyHash(key)]) key = newVipKey();
  const hash = vipKeyHash(key);
  keys[hash] = normalizeVipKey({
    id: crypto.randomBytes(4).toString("hex"),
    activa: true,
    durationMinutes: WEB_KEY_DURATION_MINUTES,
    maxUsers: 1,
    users: [],
    createdAt: now,
    webKey: true,
  });
  if (!(await saveVipKeys(keys)))
    return { code: 503, body: { ok: false, error: "storage_unavailable", message: "El servidor no pudo generar tu key, intenta luego." } };
  const record = {
    hash, createdAt: now,
    expiresAt: now + WEB_KEY_DURATION_MINUTES * 60,
  };
  registry[data.id] = record;
  registry[data.ip] = record;
  const freeRegistry = await readFreeKeys();
  freeRegistry.byEmail[data.email] = { hash, createdAt: now };
  freeRegistry.byHwid[data.hwid] = { email: data.email, createdAt: now };
  await configSet("hub_free_keys", JSON.stringify(freeRegistry));
  if (!(await configSet("hub_web_keys", JSON.stringify(registry)))) {
    delete keys[hash];
    await saveVipKeys(keys);
    return { code: 503, body: { ok: false, error: "storage_unavailable", message: "El servidor no pudo generar tu key, intenta luego." } };
  }
  return {
    code: 200,
    body: {
      ok: true, key,
      durationMinutes: WEB_KEY_DURATION_MINUTES,
      message: "Tu key de 7 horas está lista. Cópiala y canjéala en X-DRIVE.",
    },
  };
}

function sendHtml(res, code, html) {
  res.writeHead(code, {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-cache",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy":
      "default-src 'none'; style-src 'unsafe-inline'; " +
      "script-src 'unsafe-inline'; connect-src 'self'; " +
      "img-src data:; base-uri 'none'; form-action 'none'",
  });
  res.end(html);
}

const WEB_CSS = `
*{box-sizing:border-box;margin:0;padding:0}
body{min-height:100vh;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
background:radial-gradient(900px 500px at 50% -10%,#14532d 0%,#052e16 45%,#020a05 100%);
color:#ecfdf5;display:flex;align-items:center;justify-content:center;padding:24px 16px}
.card{width:100%;max-width:480px;background:rgba(6,30,18,.82);border:1px solid #22c55e55;
border-radius:24px;padding:36px 28px;box-shadow:0 24px 60px rgba(0,0,0,.55);text-align:center}
.logo{width:76px;height:76px;margin:0 auto 18px;border-radius:22px;display:flex;
align-items:center;justify-content:center;font-size:38px;font-weight:900;color:#052e16;
background:linear-gradient(145deg,#4ade80,#16a34a);box-shadow:0 10px 30px #22c55e66}
h1{font-size:34px;letter-spacing:2px;font-weight:900}
h1 span{color:#4ade80}
.sub{color:#a7f3d0;margin:12px 0 26px;line-height:1.55;font-size:16px}
.btn{display:block;width:100%;padding:16px;border:0;border-radius:16px;cursor:pointer;
font-size:18px;font-weight:800;text-decoration:none;color:#052e16;
background:linear-gradient(145deg,#4ade80,#22c55e);box-shadow:0 8px 24px #22c55e55;
transition:transform .12s,opacity .12s}
.btn:active{transform:scale(.98)}
.btn:disabled{opacity:.35;cursor:not-allowed;box-shadow:none}
.btn.ghost{background:transparent;color:#4ade80;border:1px solid #22c55e88;box-shadow:none;margin-top:12px}
.feats{display:grid;grid-template-columns:1fr 1fr 1fr;gap:10px;margin-top:26px}
.feat{background:#ffffff0d;border:1px solid #ffffff1a;border-radius:14px;padding:14px 6px;font-size:13px;color:#d1fae5}
.feat b{display:block;font-size:17px;color:#4ade80;margin-bottom:4px}
.steps{text-align:left;margin:0 0 24px;display:grid;gap:14px}
.step{display:flex;gap:14px;align-items:flex-start;background:#ffffff0a;
border:1px solid #ffffff14;border-radius:16px;padding:14px}
.num{flex:0 0 34px;width:34px;height:34px;border-radius:50%;display:flex;align-items:center;
justify-content:center;font-weight:900;color:#052e16;background:linear-gradient(145deg,#4ade80,#22c55e)}
.step p{color:#d1fae5;line-height:1.45;font-size:15px}
.step b{color:#fff}
#identity{color:#86efac;font-size:14px;margin:-8px 0 20px;word-break:break-all}
#status{min-height:24px;color:#a7f3d0;margin:18px 0 6px;line-height:1.5;font-size:15px}
#status a{color:#4ade80;font-weight:700}
#count{font-size:64px;font-weight:900;color:#4ade80;line-height:1.1;display:none}
.bar{height:10px;border-radius:99px;background:#ffffff1a;overflow:hidden;margin:14px 0 4px;display:none}
.bar i{display:block;height:100%;width:0;background:linear-gradient(90deg,#16a34a,#4ade80);transition:width 1s linear}
#result{display:none;margin-top:22px}
#keyBox{width:100%;padding:16px;border-radius:14px;border:1px dashed #22c55e;
background:#052e16;color:#bbf7d0;font-family:ui-monospace,monospace;font-size:18px;
text-align:center;letter-spacing:1px}
#progress{font-weight:800;color:#4ade80;margin:0 0 12px;font-size:17px}
.dots{display:flex;gap:10px;justify-content:center;margin:0 0 20px}
.dot{width:16px;height:16px;border-radius:50%;background:#ffffff22;border:1px solid #22c55e66}
.dot.on{background:#4ade80;box-shadow:0 0 14px #22c55eaa}
.note{color:#6ee7b7aa;font-size:13px;margin-top:22px;line-height:1.5}
.err{color:#fca5a5!important}
`;

function webPage(title, bodyHtml, scriptHtml) {
  return "<!DOCTYPE html>\n<html lang=\"es\">\n<head>\n" +
    "<meta charset=\"utf-8\">\n" +
    "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n" +
    MONETAG_META + "\n" +
    MONETAG_VIGNETTE + "\n" +
    "<title>" + title + "</title>\n" +
    "<meta name=\"description\" content=\"X-DRIVE: bots, juegos locales y juegos en línea. Genera tu key de 7 horas.\">\n" +
    "<style>" + WEB_CSS + "</style>\n</head>\n<body>\n" +
    "<main class=\"card\">" + bodyHtml + "</main>\n" +
    (scriptHtml ? "<script>" + scriptHtml + "</script>\n" : "") +
    "</body>\n</html>";
}

function homePage() {
  return webPage("X-DRIVE",
    "<div class=\"logo\">X</div>" +
    "<h1>X-<span>DRIVE</span></h1>" +
    "<p class=\"sub\">Bots de WhatsApp y Telegram, juegos locales y juegos en línea, todo en una sola app.</p>" +
    "<a class=\"btn\" href=\"/generar-key\">Generar key de 7 horas</a>" +
    "<div class=\"feats\">" +
    "<div class=\"feat\"><b>Bots</b>WhatsApp y Telegram</div>" +
    "<div class=\"feat\"><b>Juegos</b>Locales y en línea</div>" +
    "<div class=\"feat\"><b>7 horas</b>Key viendo 5 anuncios</div>" +
    "</div>" +
    "<p class=\"note\">Genera tu key gratis viendo 5 anuncios y canjéala en la app X-DRIVE. Puedes generar una cada 7 horas.</p>",
    "");
}

const GENERAR_KEY_SCRIPT = `
var params = new URLSearchParams(location.hash.replace(/^#/, ""));
var accountToken = params.get("t") || "";
var token = "";
var smartlink = "";
var completed = 0;
var totalSteps = 5;
var waitSeconds = 10;
var adBtn = document.getElementById("adBtn");
var genBtn = document.getElementById("genBtn");
var statusEl = document.getElementById("status");
var countEl = document.getElementById("count");
var barEl = document.getElementById("bar");
var barFill = document.getElementById("barFill");
var progressEl = document.getElementById("progress");
document.getElementById("identity").textContent = accountToken
  ? "Key para tu cuenta de X-DRIVE"
  : "Abre esta página desde el botón de la app X-DRIVE.";
function setStatus(text, isErr) {
  statusEl.textContent = text;
  statusEl.className = isErr ? "err" : "";
}
function renderProgress() {
  progressEl.textContent = "Progreso: " + completed + "/" + totalSteps + " anuncios";
  var dots = document.querySelectorAll(".dot");
  for (var i = 0; i < dots.length; i++) {
    dots[i].className = "dot" + (i < completed ? " on" : "");
  }
  if (completed >= totalSteps) {
    adBtn.disabled = true;
    adBtn.textContent = "Anuncios completados " + totalSteps + "/" + totalSteps;
    genBtn.disabled = false;
  } else {
    adBtn.textContent = "Ver anuncio " + (completed + 1) + " de " + totalSteps;
  }
}
function postJson(url, body) {
  return fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body)
  }).then(function (r) {
    return r.json().then(function (j) { return { code: r.status, body: j }; });
  });
}
function alreadyUsed(message) {
  adBtn.disabled = true;
  genBtn.disabled = true;
  setStatus(message || "Podrás generar otra cuando pasen 7 horas desde tu última key.", true);
}
function countdownThen(done) {
  // El paso solo cuenta si la página estuvo oculta/sin foco al
  // menos 8 s de los 10 (en la pestaña del anuncio). Regresar
  // al instante pausa la cuenta con aviso.
  countEl.style.display = "block"; barEl.style.display = "block";
  var startedAt = Date.now(); var awayMs = 0;
  var lastTick = Date.now(); var warned = false;
  function away() { return document.hidden || !document.hasFocus(); }
  function render() {
    var elapsed = Date.now() - startedAt;
    var leftMs = Math.max(10000 - elapsed, 8000 - awayMs, 0);
    countEl.textContent = Math.ceil(leftMs / 1000);
    barFill.style.width = Math.min(100, (awayMs / 8000) * 100) + "%";
  }
  render();
  var timer = setInterval(function () {
    var now = Date.now();
    if (away()) awayMs += now - lastTick;
    lastTick = now; render();
    var elapsed = now - startedAt;
    if (!away() && awayMs < 8000 && elapsed > 1500 && !warned) {
      warned = true;
      setStatus("Vuelve al anuncio, te faltan " + Math.ceil((8000 - awayMs) / 1000) + " s ahí para que cuente.", true);
    }
    if (away()) warned = false;
    if (awayMs >= 8000 && elapsed >= 10000) {
      clearInterval(timer); countEl.textContent = "0"; barFill.style.width = "100%"; done();
    }
  }, 250);
}
function finishStep() {
  postJson("/hub/web-key/step", { token: token }).then(function (r) {
    if (r.code === 409 && r.body && (r.body.error === "key_gratis_en_espera" || r.body.error === "key_gratis_ya_usada")) {
      alreadyUsed(r.body && r.body.message);
      return;
    }
    if (!r.body || !r.body.ok) {
      token = ""; completed = 0; renderProgress();
      adBtn.disabled = false;
      setStatus((r.body && r.body.message) || "Algo falló, vuelve a empezar.", true);
      return;
    }
    token = r.body.token;
    smartlink = r.body.smartlink || smartlink;
    completed = r.body.step;
    renderProgress();
    if (completed >= totalSteps) {
      setStatus("Listo " + totalSteps + "/" + totalSteps + ": ya puedes generar tu key de 7 horas.");
    } else {
      adBtn.disabled = false;
      setStatus("Anuncio " + completed + "/" + totalSteps + " listo. Sigue con el siguiente.");
    }
  }).catch(function () {
    adBtn.disabled = false;
    setStatus("Sin conexión con el servidor, intenta otra vez.", true);
  });
}
adBtn.addEventListener("click", function () {
  if (completed >= totalSteps) return;
  adBtn.disabled = true;
  document.getElementById("result").style.display = "none";
  var win = window.open("about:blank", "_blank");
  function openAd() {
    if (win) {
      win.location.href = smartlink;
      setStatus("El anuncio " + (completed + 1) + "/" + totalSteps +
        " se abrió en otra pestaña. Quédate ahí 10 segundos y luego vuelve.");
    } else {
      statusEl.innerHTML = "";
      var a = document.createElement("a");
      a.href = smartlink; a.target = "_blank"; a.rel = "noopener";
      a.textContent = "Toca aquí para ver el anuncio " + (completed + 1) + "/" + totalSteps;
      statusEl.appendChild(a);
      statusEl.appendChild(document.createTextNode(" y vuelve a esta pestaña."));
    }
    countdownThen(finishStep);
  }
  if (token) {
    openAd();
    return;
  }
  setStatus("Preparando tus anuncios...");
  postJson("/hub/web-key/start", { accountToken: accountToken }).then(function (r) {
    if (r.code === 409 && r.body && (r.body.error === "key_gratis_en_espera" || r.body.error === "key_gratis_ya_usada")) {
      if (win) win.close();
      alreadyUsed(r.body && r.body.message);
      return;
    }
    if (!r.body || !r.body.ok) {
      if (win) win.close();
      adBtn.disabled = false;
      setStatus((r.body && r.body.message) || "Algo falló, intenta otra vez.", true);
      return;
    }
    token = r.body.token;
    smartlink = r.body.smartlink;
    totalSteps = r.body.totalSteps || totalSteps;
    waitSeconds = r.body.waitSeconds || waitSeconds;
    openAd();
  }).catch(function () {
    if (win) win.close();
    adBtn.disabled = false;
    setStatus("Sin conexión con el servidor, intenta otra vez.", true);
  });
});
genBtn.addEventListener("click", function () {
  if (!token || completed < totalSteps) return;
  genBtn.disabled = true;
  setStatus("Generando tu key...");
  postJson("/hub/web-key/generate", { token: token }).then(function (r) {
    if (r.body && r.body.ok && r.body.key) {
      document.getElementById("keyBox").value = r.body.key;
      document.getElementById("result").style.display = "block";
      setStatus(r.body.message || "Tu key de 7 horas está lista.");
      return;
    }
    if (r.code === 409 && r.body && (r.body.error === "key_gratis_en_espera" || r.body.error === "key_gratis_ya_usada")) {
      alreadyUsed(r.body && r.body.message);
      return;
    }
    genBtn.disabled = false;
    setStatus((r.body && r.body.message) || "Algo falló, intenta otra vez.", true);
  }).catch(function () {
    genBtn.disabled = false;
    setStatus("Sin conexión con el servidor, intenta otra vez.", true);
  });
});
document.getElementById("copyBtn").addEventListener("click", function () {
  var box = document.getElementById("keyBox");
  function done() { setStatus("Key copiada. Pégala en X-DRIVE para canjearla."); }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(box.value).then(done, function () {
      box.select(); document.execCommand("copy"); done();
    });
  } else {
    box.select(); document.execCommand("copy"); done();
  }
});
renderProgress();
`;

function generarKeyPage() {
  return webPage("Generar key — X-DRIVE",
    "<div class=\"logo\">X</div>" +
    "<h1>Key de <span>7 horas</span></h1>" +
    "<p class=\"sub\">Ve 5 anuncios y genera tu key de X-DRIVE. Puedes generar una cada 7 horas.</p>" +
    "<p id=\"identity\"></p>" +
    "<div class=\"steps\">" +
    "<div class=\"step\"><div class=\"num\">1</div><p><b>Ve 5 anuncios:</b> cada uno se abre en otra pestaña.</p></div>" +
    "<div class=\"step\"><div class=\"num\">2</div><p><b>Quédate 10 segundos</b> en la pestaña del anuncio; si regresas antes, no cuenta.</p></div>" +
    "<div class=\"step\"><div class=\"num\">3</div><p><b>Genera tu key</b> de 7 horas y cópiala para canjearla en la app.</p></div>" +
    "</div>" +
    "<p id=\"progress\">Progreso: 0/5 anuncios</p>" +
    "<div class=\"dots\"><span class=\"dot\"></span><span class=\"dot\"></span><span class=\"dot\"></span><span class=\"dot\"></span><span class=\"dot\"></span></div>" +
    "<button class=\"btn\" id=\"adBtn\" type=\"button\">Ver anuncio 1 de 5</button>" +
    "<div id=\"count\"></div>" +
    "<div class=\"bar\" id=\"bar\"><i id=\"barFill\"></i></div>" +
    "<p id=\"status\"></p>" +
    "<button class=\"btn\" id=\"genBtn\" type=\"button\" disabled>Generar key</button>" +
    "<div id=\"result\">" +
    "<input id=\"keyBox\" readonly value=\"\">" +
    "<button class=\"btn ghost\" id=\"copyBtn\" type=\"button\">Copiar key</button>" +
    "</div>" +
    "<p class=\"note\">Una cada 7 horas: cuando pase ese tiempo desde tu última key, puedes ver los 5 anuncios y generar otra.</p>",
    GENERAR_KEY_SCRIPT);
}

async function handlePublish(payload, ip) {
  const name = str(payload.name, 60);
  const category = str(payload.category, 10);
  const description = str(payload.description, 600);
  const version = str(payload.version, 20) || "1.0";
  const author = str(payload.author, 40) || "Anónimo";
  const downloadUrl = str(payload.downloadUrl, 500);

  const bad = (error, message) => ({ code: 400, body: { ok: false, error, message } });
  if (name.length < 3) return bad("bad_name", "El nombre necesita al menos 3 letras.");
  if (!CATEGORIES.includes(category))
    return bad("bad_category", "Categoría inválida: usa bots, local u online.");
  if (description.length < 10)
    return bad("bad_description", "La descripción necesita al menos 10 letras, cuenta qué hace tu app.");
  if (!/^[0-9][0-9A-Za-z.\-]{0,19}$/.test(version))
    return bad("bad_version", "Versión inválida, ejemplo: 1.0");
  if (!downloadUrl.startsWith("https://") || downloadUrl.length < 12)
    return bad("bad_url", "La URL de descarga debe empezar con https://");
  try {
    const u = new URL(downloadUrl);
    if (u.protocol !== "https:" || !u.hostname.includes("."))
      return bad("bad_url", "La URL de descarga no se ve válida.");
  } catch {
    return bad("bad_url", "La URL de descarga no se ve válida.");
  }
  if (hasHtml(name) || hasHtml(description) || hasHtml(author) || hasHtml(downloadUrl))
    return bad("bad_content", "Sin HTML ni códigos raros en los textos, wey.");

  let pending = [];
  const raw = await configGet("hub_pending");
  if (raw) {
    try {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) pending = parsed;
    } catch {}
  }
  if (pending.length >= MAX_PENDING)
    return { code: 429, body: { ok: false, error: "queue_full", message: "Hay muchas apps en revisión, intenta luego." } };
  if (pending.some((p) => p && p.name === name && p.downloadUrl === downloadUrl))
    return { code: 409, body: { ok: false, error: "duplicate", message: "Esa app ya está pendiente de revisión." } };

  const entry = {
    id: crypto.randomBytes(6).toString("hex"),
    name,
    category,
    description,
    version,
    author,
    downloadUrl,
    status: "pendiente_revision",
    ts: Math.floor(Date.now() / 1000),
    ipHash: crypto.createHash("sha256").update(String(ip)).digest("hex").slice(0, 12),
  };
  pending.push(entry);
  const saved = await configSet("hub_pending", JSON.stringify(pending));
  if (!saved)
    return { code: 503, body: { ok: false, error: "storage_unavailable", message: "El servidor no pudo guardar, intenta luego." } };
  return {
    code: 200,
    body: {
      ok: true,
      status: "pendiente_revision",
      message: "¡Recibida! Tu app quedó pendiente de revisión en el servidor. Si pasa, aparece en el catálogo.",
    },
  };
}

function menuChispitaPage() {
  const tel = "527701201242";
  const btn = (emoji, titulo, desc, cmd) =>
    `<a class="btn" href="https://wa.me/${tel}?text=${encodeURIComponent(cmd)}"><span class="e">${emoji}</span><span><b>${titulo}</b><small>${desc}</small></span></a>`;
  return `<!DOCTYPE html><html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CHISPITA FREE</title>
<style>
*{box-sizing:border-box;margin:0;font-family:system-ui,sans-serif}
body{background:#0a0a0f;color:#fff;padding:20px 16px 40px;max-width:520px;margin:auto}
h1{text-align:center;font-size:34px;letter-spacing:1px}
h1 span{color:#ff2e9a}
p.sub{text-align:center;color:#bbb;margin:6px 0 22px}
.btn{display:flex;gap:14px;align-items:center;background:#17171f;border:2px solid #ff2e9a55;border-radius:18px;padding:16px;margin:12px 0;color:#fff;text-decoration:none}
.btn:active{background:#ff2e9a33}
.e{font-size:30px}
b{font-size:19px;display:block}
small{color:#aaa;font-size:14px}
.foot{text-align:center;color:#777;margin-top:24px;font-size:13px}
</style></head><body>
<h1>CHISPITA <span>FREE</span> 😈</h1>
<p class="sub">Bot de WhatsApp • Gratis para todos</p>
${btn("🔊","Sticker con audio","Manda un video con #audiow","#audiow")}
${btn("🎵","TikTok sin marca de agua","Manda el link con #tiktok","#tiktok ")}
${btn("💬","Preguntar a Chispita","#ia tu pregunta","#ia ")}
${btn("🎬","Generar video","Límite 5 cada 24 horas","#video ")}
${btn("🖼️","Generar imagen","Límite 15 cada 24 horas","#imagen ")}
${btn("🛡️","Anti-links y anti-spam","Protecciones del grupo","#grupo")}
<div class="foot">Pica una opción y se abre el chat con el comando listo 👆</div>
</body></html>`;
}

async function hubHandler(req, res, p, searchParams) {
  const ip = String(req.headers["x-forwarded-for"] || req.socket?.remoteAddress || "?").split(",")[0].trim();
  // Service worker de verificación de Monetag en la raíz pública.
  if ((req.method === "GET" || req.method === "HEAD") && p === "/sw.js") {
    res.writeHead(200, {
      "Content-Type": "application/javascript; charset=utf-8",
      "Content-Length": Buffer.byteLength(MONETAG_SW),
      "Cache-Control": "public, max-age=3600",
      "Service-Worker-Allowed": "/",
    });
    res.end(req.method === "HEAD" ? undefined : MONETAG_SW);
    return true;
  }
  if (req.method === "GET" && p === "/menu-chispita") {
    sendHtml(res, 200, menuChispitaPage());
    return true;
  }
  // Web pública X-DRIVE (raíz con meta Monetag + generador de keys).
  if (req.method === "GET" && (p === "/" || p === "/generar-key")) {
    if (rateLimited("web:" + ip, 120)) {
      sendJson(res, 429, { ok: false, error: "rate_limited" });
      return true;
    }
    sendHtml(res, 200, p === "/" ? homePage() : generarKeyPage());
    return true;
  }
  if (!p.startsWith("/hub/")) return false;

  if (req.method === "GET" && p === "/hub/health") {
    sendJson(res, 200, { ok: true, service: "vexel-apps" });
    return true;
  }
  if (req.method === "GET" && p === "/hub/catalog") {
    if (rateLimited("cat:" + ip, 60)) {
      sendJson(res, 429, { ok: false, error: "rate_limited" });
      return true;
    }
    // El contenido solo sale con token de sesión (firma válida).
    const td = tokenData(req.headers["x-hub-token"]);
    if (!td) {
      sendJson(res, 401, { ok: false, error: "unauthorized" });
      return true;
    }
    // Identidad opcional para likedByMe; token malo = false, sin error.
    let email = null;
    if (req.headers["x-account-token"]) {
      const resolved = await resolveAccountByToken(req.headers["x-account-token"]);
      if (resolved) email = resolved.email;
    }
    const { code, body } = await handleCatalog(td.plan, email);
    sendJson(res, code, body);
    return true;
  }
  if (req.method === "GET" && p === "/hub/photo") {
    if (rateLimited("photo:" + ip, 600)) {
      sendJson(res, 429, { ok: false, error: "rate_limited" });
      return true;
    }
    const id = str(searchParams ? searchParams.get("id") : "", 60);
    const photos = id ? await readPhotos() : {};
    const ph = photos[id];
    if (!ph || typeof ph.b64 !== "string" ||
        !["image/jpeg", "image/png", "image/webp"].includes(ph.mime)) {
      sendJson(res, 404, { ok: false, error: "photo_no_existe" });
      return true;
    }
    const buf = Buffer.from(ph.b64, "base64");
    res.writeHead(200, {
      "Content-Type": ph.mime,
      "Content-Length": buf.length,
      // La URL lleva ?v=<hash8>: si la foto cambia, cambia la URL.
      "Cache-Control": "public, max-age=31536000, immutable",
      "X-Content-Type-Options": "nosniff",
    });
    res.end(buf);
    return true;
  }
  if ((req.method === "POST" && p === "/hub/like") ||
      (p === "/hub/comments" &&
        (req.method === "GET" || req.method === "POST" || req.method === "DELETE"))) {
    if (rateLimited("social:" + ip, req.method === "GET" ? 120 : 60)) {
      sendJson(res, 429, { ok: false, error: "rate_limited" });
      return true;
    }
    if (req.method === "GET") {
      // Como el catálogo: exige x-hub-token; la cuenta es opcional
      // y solo marca mine.
      const td = tokenData(req.headers["x-hub-token"]);
      if (!td) {
        sendJson(res, 401, { ok: false, error: "unauthorized" });
        return true;
      }
      let email = null;
      if (req.headers["x-account-token"]) {
        const resolved = await resolveAccountByToken(req.headers["x-account-token"]);
        if (resolved) email = resolved.email;
      }
      const { code, body } = await handleCommentsList(
        searchParams ? searchParams.get("appId") : "", email);
      sendJson(res, code, body);
      return true;
    }
    let payload;
    try {
      payload = JSON.parse(await readBody(req));
    } catch {
      sendJson(res, 400, { ok: false, error: "bad_json" });
      return true;
    }
    const handler = p === "/hub/like" ? handleLike
      : req.method === "DELETE" ? handleCommentDelete : handleCommentCreate;
    const { code, body } = await handler(payload || {});
    sendJson(res, code, body);
    return true;
  }
  if (req.method === "POST" && p === "/hub/session") {
    if (rateLimited("ses:" + ip, 30)) {
      sendJson(res, 429, { ok: false, error: "rate_limited" });
      return true;
    }
    let payload;
    try {
      payload = JSON.parse(await readBody(req));
    } catch {
      sendJson(res, 400, { ok: false, error: "bad_json" });
      return true;
    }
    const { code, body } = await handleSession(payload || {});
    sendJson(res, code, body);
    return true;
  }
  if (req.method === "GET" && p === "/hub/control") {
    // La app revisa cada ~10 s (muerte en tiempo real): límite amplio.
    if (rateLimited("ctl:" + ip, 600)) {
      sendJson(res, 429, { ok: false, error: "rate_limited" });
      return true;
    }
    const control = await readControl();
    sendJson(res, 200, { ok: true, ...control });
    return true;
  }
  if (req.method === "POST" && p === "/hub/admin/control") {
    if (rateLimited("adm:" + ip, 20)) {
      sendJson(res, 429, { ok: false, error: "rate_limited" });
      return true;
    }
    if (!(await adminOk(req))) {
      sendJson(res, 401, { ok: false, error: "unauthorized" });
      return true;
    }
    let payload;
    try {
      payload = JSON.parse(await readBody(req));
    } catch {
      sendJson(res, 400, { ok: false, error: "bad_json", message: "Datos inválidos." });
      return true;
    }
    const { code, body } = await handleAdminControl(payload || {});
    sendJson(res, code, body);
    return true;
  }
  if (req.method === "POST" && p === "/hub/access") {
    if (rateLimited("acc:" + ip, 30)) {
      sendJson(res, 429, { ok: false, error: "rate_limited" });
      return true;
    }
    let payload;
    try {
      payload = JSON.parse(await readBody(req));
    } catch {
      sendJson(res, 400, { ok: false, error: "bad_json" });
      return true;
    }
    payload = payload || {};
    // Intentos VIP limitados por IP + HWID: 5 por minuto.
    if (payload.plan === "vip") {
      const hwidKey = typeof payload.hwid === "string" ? payload.hwid.slice(0, 64) : "?";
      if (rateLimited("vip:" + ip + ":" + hwidKey, 5)) {
        sendJson(res, 429, { ok: false, error: "rate_limited", message: "Demasiados intentos VIP, espera un minuto." });
        return true;
      }
    }
    const { code, body } = await handleAccess(payload);
    sendJson(res, code, body);
    return true;
  }
  if (req.method === "POST" && p === "/hub/admin/vip-password") {
    if (rateLimited("adm:" + ip, 20)) {
      sendJson(res, 429, { ok: false, error: "rate_limited" });
      return true;
    }
    if (!(await adminOk(req))) {
      sendJson(res, 401, { ok: false, error: "unauthorized" });
      return true;
    }
    let payload;
    try {
      payload = JSON.parse(await readBody(req));
    } catch {
      sendJson(res, 400, { ok: false, error: "bad_json", message: "Datos inválidos." });
      return true;
    }
    const { code, body } = await handleAdminVipPassword(payload || {});
    sendJson(res, code, body);
    return true;
  }
  if ((req.method === "POST" && p === "/hub/admin/vip-keys") ||
      (req.method === "GET" && p === "/hub/admin/vip-keys") ||
      (req.method === "POST" && p === "/hub/admin/vip-keys/disable") ||
      (req.method === "POST" && p === "/hub/admin/vip-keys/delete")) {
    if (rateLimited("admk:" + ip, 60)) {
      sendJson(res, 429, { ok: false, error: "rate_limited" });
      return true;
    }
    if (!(await adminOk(req))) {
      sendJson(res, 401, { ok: false, error: "unauthorized" });
      return true;
    }
    if (req.method === "GET") {
      const { code, body } = await handleAdminVipKeysList();
      sendJson(res, code, body);
      return true;
    }
    let payload;
    try {
      payload = JSON.parse(await readBody(req));
    } catch {
      sendJson(res, 400, { ok: false, error: "bad_json", message: "Datos inválidos." });
      return true;
    }
    const handler = p.endsWith("/disable") ? handleAdminVipKeysDisable
      : p.endsWith("/delete") ? handleAdminVipKeysDelete : handleAdminVipKeysCreate;
    const { code, body } = await handler(payload || {});
    sendJson(res, code, body);
    return true;
  }
  if (req.method === "POST" &&
      (p === "/hub/account/register" || p === "/hub/account/login" || p === "/hub/account/me")) {
    if (rateLimited("acct:" + ip, 15)) {
      sendJson(res, 429, { ok: false, error: "rate_limited", message: "Demasiados intentos, espera un minuto." });
      return true;
    }
    let payload;
    try {
      payload = JSON.parse(await readBody(req));
    } catch {
      sendJson(res, 400, { ok: false, error: "bad_json" });
      return true;
    }
    payload = payload || {};
    // Intentos de login limitados por IP + correo.
    if (p === "/hub/account/login") {
      const emailKey = normalizeEmail(payload.email).slice(0, 80);
      if (rateLimited("login:" + ip + ":" + emailKey, 8)) {
        sendJson(res, 429, { ok: false, error: "rate_limited", message: "Demasiados intentos, espera un minuto." });
        return true;
      }
    }
    const handler = p === "/hub/account/register" ? handleAccountRegister
      : p === "/hub/account/login" ? handleAccountLogin
      : handleAccountMe;
    const { code, body } = await handler(payload);
    sendJson(res, code, body);
    return true;
  }
  if (p === "/hub/admin/catalog" && (req.method === "GET" || req.method === "POST" || req.method === "DELETE")) {
    if (rateLimited("admc:" + ip, 60)) {
      sendJson(res, 429, { ok: false, error: "rate_limited" });
      return true;
    }
    if (!(await adminOk(req))) {
      sendJson(res, 401, { ok: false, error: "unauthorized" });
      return true;
    }
    if (req.method === "GET") {
      const { code, body } = await handleAdminCatalogList();
      sendJson(res, code, body);
      return true;
    }
    if (req.method === "DELETE") {
      const id = searchParams ? searchParams.get("id") : "";
      const { code, body } = await handleAdminCatalogDelete(id || "");
      sendJson(res, code, body);
      return true;
    }
    let payload;
    try {
      // Con foto en base64 (máx 500 KB) el cuerpo crece: límite amplio.
      payload = JSON.parse(await readBody(req, 1200000));
    } catch (e) {
      if (e && e.message === "body_too_big") {
        sendJson(res, 413, { ok: false, error: "body_too_big", message: "La foto es demasiado grande: máximo 500 KB." });
      } else {
        sendJson(res, 400, { ok: false, error: "bad_json", message: "Datos inválidos." });
      }
      return true;
    }
    const { code, body } = await handleAdminCatalogCreate(payload || {});
    sendJson(res, code, body);
    return true;
  }
  if ((req.method === "POST" && p === "/hub/admin/catalog/update") ||
      (p === "/hub/admin/comments" &&
        (req.method === "GET" || req.method === "DELETE"))) {
    if (rateLimited("admc:" + ip, 60)) {
      sendJson(res, 429, { ok: false, error: "rate_limited" });
      return true;
    }
    if (!(await adminOk(req))) {
      sendJson(res, 401, { ok: false, error: "unauthorized" });
      return true;
    }
    if (req.method === "GET") {
      const { code, body } = await handleAdminCommentsList(
        searchParams ? searchParams.get("appId") : "");
      sendJson(res, code, body);
      return true;
    }
    let payload;
    try {
      payload = JSON.parse(await readBody(req, 1200000));
    } catch (e) {
      if (e && e.message === "body_too_big") {
        sendJson(res, 413, { ok: false, error: "body_too_big", message: "La foto es demasiado grande: máximo 500 KB." });
      } else {
        sendJson(res, 400, { ok: false, error: "bad_json", message: "Datos inválidos." });
      }
      return true;
    }
    payload = payload || {};
    // Moderación también acepta appId/commentId por query.
    if (p === "/hub/admin/comments" && searchParams) {
      if (!payload.appId) payload.appId = searchParams.get("appId") || "";
      if (!payload.commentId) payload.commentId = searchParams.get("commentId") || "";
    }
    const handler = p === "/hub/admin/comments"
      ? handleAdminCommentDelete : handleAdminCatalogUpdate;
    const { code, body } = await handler(payload);
    sendJson(res, code, body);
    return true;
  }
  if (req.method === "GET" && p === "/hub/announcements") {
    if (rateLimited("ann:" + ip, 120)) {
      sendJson(res, 429, { ok: false, error: "rate_limited" });
      return true;
    }
    // Público como /hub/control: son textos de anuncio, sin
    // secretos. Devuelve ambos planes aunque venga ?plan=.
    const { code, body } = await handleAnnouncements();
    sendJson(res, code, body);
    return true;
  }
  if (p === "/hub/admin/announcements" &&
      (req.method === "GET" || req.method === "POST")) {
    if (rateLimited("admc:" + ip, 60)) {
      sendJson(res, 429, { ok: false, error: "rate_limited" });
      return true;
    }
    if (!(await adminOk(req))) {
      sendJson(res, 401, { ok: false, error: "unauthorized" });
      return true;
    }
    if (req.method === "GET") {
      const { code, body } = await handleAnnouncements();
      sendJson(res, code, body);
      return true;
    }
    let payload;
    try {
      payload = JSON.parse(await readBody(req));
    } catch {
      sendJson(res, 400, { ok: false, error: "bad_json", message: "Datos inválidos." });
      return true;
    }
    const { code, body } = await handleAdminAnnouncementsSave(payload || {});
    sendJson(res, code, body);
    return true;
  }
  if (req.method === "POST" && p === "/hub/free-key") {
    if (rateLimited("freekey:" + ip, 10)) {
      sendJson(res, 429, { ok: false, error: "rate_limited", message: "Vas muy rápido, espera un minuto." });
      return true;
    }
    let payload;
    try {
      payload = JSON.parse(await readBody(req));
    } catch {
      sendJson(res, 400, { ok: false, error: "bad_json" });
      return true;
    }
    const { code, body } = await handleFreeKey(payload || {});
    sendJson(res, code, body);
    return true;
  }
  if (req.method === "POST" &&
      (p === "/hub/web-key/start" || p === "/hub/web-key/step" ||
       p === "/hub/web-key/generate")) {
    if (rateLimited("webkey:" + ip, 30)) {
      sendJson(res, 429, { ok: false, error: "rate_limited", message: "Vas muy rápido, espera un minuto." });
      return true;
    }
    let payload;
    try {
      payload = JSON.parse(await readBody(req));
    } catch {
      sendJson(res, 400, { ok: false, error: "bad_json" });
      return true;
    }
    const { code, body } = p.endsWith("/start")
      ? await handleWebKeyStart(payload || {}, ip)
      : p.endsWith("/step")
        ? await handleWebKeyStep(payload || {})
        : await handleWebKeyGenerate(payload || {});
    sendJson(res, code, body);
    return true;
  }
  if (p === "/hub/admin/ad-config" &&
      (req.method === "GET" || req.method === "POST")) {
    if (rateLimited("admc:" + ip, 60)) {
      sendJson(res, 429, { ok: false, error: "rate_limited" });
      return true;
    }
    if (!(await adminOk(req))) {
      sendJson(res, 401, { ok: false, error: "unauthorized" });
      return true;
    }
    if (req.method === "GET") {
      const { smartlink } = await readAdConfig();
      sendJson(res, 200, { ok: true, smartlink });
      return true;
    }
    let payload;
    try {
      payload = JSON.parse(await readBody(req));
    } catch {
      sendJson(res, 400, { ok: false, error: "bad_json", message: "Datos inválidos." });
      return true;
    }
    const { code, body } = await handleAdminAdConfigSave(payload || {});
    sendJson(res, code, body);
    return true;
  }
  if (req.method === "POST" && p === "/hub/publish") {
    if (rateLimited("pub:" + ip, 5)) {
      sendJson(res, 429, {
        ok: false,
        error: "rate_limited",
        message: "Vas muy rápido, espera un minuto para publicar otra.",
      });
      return true;
    }
    let payload;
    try {
      payload = JSON.parse(await readBody(req));
    } catch {
      sendJson(res, 400, { ok: false, error: "bad_json", message: "Datos inválidos." });
      return true;
    }
    const { code, body } = await handlePublish(payload || {}, ip);
    sendJson(res, code, body);
    return true;
  }
  sendJson(res, 404, { ok: false, error: "not_found" });
  return true;
}

module.exports = { hubHandler, handleCatalog, handlePublish, handleSession, handleAccess, handleLike, handleCommentsList, handleCommentCreate, handleCommentDelete, handleAdminCatalogUpdate, handleAnnouncements, handleAdminAnnouncementsSave, handleFreeKey, handleWebKeyStart, handleWebKeyStep, handleWebKeyGenerate, handleAdminAdConfigSave, readAdConfig, homePage, generarKeyPage, decodePhoto, tokenOk, tokenData, SEED, CATEGORIES };
