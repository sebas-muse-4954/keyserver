// handler.js — request handler reutilizable del keyserver.
// Lo usan server.js (local, con http.createServer) y api/index.js (Vercel
// serverless). Solo módulos built-in de Node.js (crypto + fetch global).
// Datos en Supabase (PostgREST): tablas keys, devices, reports (RLS activado,
// el servidor usa service_role, que elude RLS).
// Secretos por variables de entorno (SUPABASE_URL, SUPABASE_SERVICE_KEY,
// AES_KEY hex, ADMIN_SECRET); en local caen a secrets.json (0600). En Vercel
// no existe secrets.json: el read falla y se ignora, mandan las env vars.
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { espHandler } = require("./esp");
const { chatHandler } = require("./chat");
const { retoHandler } = require("./reto");
const { grannyHandler } = require("./granny");
const { lib2driveHandler } = require("./lib2drive");

const DIR = __dirname;
const SECRETS_FILE = path.join(DIR, "secrets.json");

let secrets = {};
try {
  secrets = JSON.parse(fs.readFileSync(SECRETS_FILE, "utf8"));
} catch {
  // En Render no hay secrets.json: todo viene por env vars.
}

const SUPABASE_URL = (process.env.SUPABASE_URL || secrets.supabaseUrl || "").replace(/\/$/, "");
const SUPABASE_KEY =
  process.env.SUPABASE_SERVICE_KEY ||
  process.env.SUPABASE_SERVICE_ROLE_KEY ||
  secrets.supabaseServiceKey ||
  "";
const AES_KEY = Buffer.from(process.env.AES_KEY || secrets.aesKey || "", "hex");
const ADMIN_SECRET = process.env.ADMIN_SECRET || secrets.adminSecret || "";

if (!SUPABASE_URL || !SUPABASE_KEY) {
  throw new Error("Falta SUPABASE_URL o SUPABASE_SERVICE_KEY (env) / supabaseUrl/supabaseServiceKey (secrets.json)");
}
if (AES_KEY.length !== 32) {
  throw new Error("Falta AES_KEY (hex 64 chars) o aesKey en secrets.json");
}
if (!ADMIN_SECRET) {
  throw new Error("Falta ADMIN_SECRET (env) / adminSecret (secrets.json)");
}

function nowSec() {
  return Math.floor(Date.now() / 1000);
}

// ---- Cliente mínimo PostgREST (Supabase REST) ----
async function sb(method, table, query, body, extraHeaders = {}) {
  const url = `${SUPABASE_URL}/rest/v1/${table}${query || ""}`;
  const res = await fetch(url, {
    method,
    headers: {
      apikey: SUPABASE_KEY,
      Authorization: `Bearer ${SUPABASE_KEY}`,
      "Content-Type": "application/json",
      ...extraHeaders,
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = null;
  }
  if (!res.ok) {
    const err = new Error(`supabase ${method} ${table}${query || ""} -> HTTP ${res.status}: ${String(text).slice(0, 200)}`);
    err.status = res.status;
    throw err;
  }
  return data;
}

// ---- Acceso a datos (filas Supabase) ----
async function getKeyRow(key) {
  const rows = await sb("GET", "keys", `?key=eq.${encodeURIComponent(key)}&select=*&limit=1`);
  return rows && rows[0] ? rows[0] : null;
}

async function getDeviceRow(deviceId) {
  const rows = await sb("GET", "devices", `?device_id=eq.${encodeURIComponent(deviceId)}&select=*&limit=1`);
  return rows && rows[0] ? rows[0] : null;
}

// Crea el device si no existe; si existe, aplica el parche (conserva first_seen).
async function upsertDevice(deviceId, patch) {
  const prev = await getDeviceRow(deviceId);
  const now = nowSec();
  if (prev) {
    await sb("PATCH", "devices", `?device_id=eq.${encodeURIComponent(deviceId)}`, {
      ...patch,
      last_seen: now,
    });
    return { ...prev, ...patch, last_seen: now };
  }
  const row = {
    device_id: deviceId,
    banned: false,
    reason: null,
    first_seen: now,
    last_seen: now,
    ...patch,
  };
  await sb("POST", "devices", "", row);
  return row;
}

// Config del servidor (canal de WhatsApp, kill de actualización, ...).
// Caché en memoria de 60 s; si Supabase falla, devuelve {} y el verify sigue.
let configCache = null;
let configCacheAt = 0;
async function getConfig() {
  const now = Date.now();
  if (configCache && now - configCacheAt < 60000) return configCache;
  try {
    const rows = await sb("GET", "config", "?select=*");
    const cfg = {};
    for (const r of rows || []) {
      // Las filas v3dev:* son el registro de instalaciones V3, no config.
      if (typeof r.key === "string" && r.key.startsWith("v3dev:")) continue;
      cfg[r.key] = r.value;
    }
    configCache = cfg;
    configCacheAt = now;
    return cfg;
  } catch {
    return configCache || {};
  }
}

// ---- Formato legacy (igual que con data.json) para /api/admin/list ----
function keyToLegacy(r) {
  return { active: r.active, expires: r.expires, deviceId: r.device_id ?? null, banned: r.banned, created: r.created_at, maxDevices: r.max_devices ?? 1 };
}
function deviceToLegacy(r) {
  return { banned: r.banned, reason: r.reason ?? null, firstSeen: r.first_seen, name: r.name ?? null };
}
function reportToLegacy(r) {
  return { ts: r.created_at, deviceId: r.device_id ?? null, reason: r.reason, details: r.details ?? null };
}

// ---- AES-256-GCM envelope ----
// Body: {"iv":"<base64 12B>","ct":"<base64>","tag":"<base64 16B>"}
// Plaintext: JSON string. AAD vacío.
function decryptEnvelope(body) {
  const env = JSON.parse(body);
  const iv = Buffer.from(env.iv, "base64");
  const ct = Buffer.from(env.ct, "base64");
  const tag = Buffer.from(env.tag, "base64");
  const decipher = crypto.createDecipheriv("aes-256-gcm", AES_KEY, iv);
  decipher.setAuthTag(tag);
  const plain = Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
  return JSON.parse(plain);
}

function encryptEnvelope(obj) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", AES_KEY, iv);
  const ct = Buffer.concat([
    cipher.update(JSON.stringify(obj), "utf8"),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();
  return JSON.stringify({
    iv: iv.toString("base64"),
    ct: ct.toString("base64"),
    tag: tag.toString("base64"),
  });
}

function sendJson(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { "Content-Type": "application/json" });
  res.end(body);
}

function sendEncrypted(res, code, obj) {
  res.writeHead(code, { "Content-Type": "application/json" });
  res.end(encryptEnvelope(obj));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

const KEY_CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // sin 0/O/1/I
function randomKey() {
  let k = "";
  const bytes = crypto.randomBytes(10);
  for (let i = 0; i < 10; i++) k += KEY_CHARS[bytes[i] % KEY_CHARS.length];
  return k;
}

const AUTO_BAN_REASONS = new Set(["tamper", "root", "frida", "emulator", "termux"]);

async function handler(req, res) {
  try {
    const url = new URL(req.url, `http://${req.headers.host}`);
    let p = url.pathname;
    // Fallback por si el rewrite de Vercel pasa la URL reescrita
    // (/api/index?__path=<ruta original>) en vez de la original.
    if (p === "/api/index" && url.searchParams.has("__path")) {
      p = "/" + url.searchParams.get("__path");
    }

    // GET /health en claro
    if (req.method === "GET" && p === "/health") {
      return sendJson(res, 200, { ok: true });
    }

    // Reto GREEN CTF v4 (juguete, aislado): /reto-green/*
    if (await retoHandler(req, res, p, sb)) return;

    // ModuloGranny-GREEN v2 (aislado): /granny-mod/*
    if (await grannyHandler(req, res, p, sb)) return;

    // ESP GRANNY: /esp/health y POST /esp/granny (IA vision en servidor)
    if (await espHandler(req, res, p, sb)) return;
    if (await chatHandler(req, res, p, sb)) return;

    // LIB2-DRIVE (tienda, entrada por usuario+HWID+IP): /lib2drive/*
    if (await lib2driveHandler(req, res, p, sb)) return;

    // Service worker de Monetag en la raíz pública (NO borrar sw.js).
    if ((req.method === "GET" || req.method === "HEAD") && p === "/sw.js") {
      try {
        const sw = fs.readFileSync(path.join(DIR, "sw.js"));
        res.writeHead(200, {
          "Content-Type": "application/javascript; charset=utf-8",
          "Content-Length": sw.length,
          "Cache-Control": "public, max-age=3600",
          "Service-Worker-Allowed": "/",
        });
        res.end(req.method === "HEAD" ? undefined : sw);
      } catch {
        return sendJson(res, 404, { error: "not_found" });
      }
      return;
    }

    // X-DRIVE descontinuado el 2026-12-28 por orden de Sebas: la tienda
    // ya no se comunica con este servidor.
    if (p.startsWith("/hub/") || p === "/" || p === "/generar-key") {
      return sendJson(res, 410, { ok: false, error: "xdrive_descontinuado" });
    }

    if (req.method !== "POST") {
      return sendJson(res, 404, { error: "not_found" });
    }

    const raw = await readBody(req);

    // Todos los demás endpoints usan el sobre cifrado
    let payload;
    try {
      payload = decryptEnvelope(raw);
    } catch {
      return sendJson(res, 400, { error: "bad_ciphertext" });
    }
    if (!payload || typeof payload !== "object") {
      return sendJson(res, 400, { error: "bad_ciphertext" });
    }

    // ---- /api/verify ----
    if (p === "/api/verify") {
      const { key, deviceId, deviceName } = payload;
      const k = await getKeyRow(key);
      if (!k) return sendEncrypted(res, 200, { ok: false, reason: "unknown_key" });
      if (k.active !== true) return sendEncrypted(res, 200, { ok: false, reason: "inactive" });
      if (k.banned === true) return sendEncrypted(res, 200, { ok: false, reason: "banned" });
      if (k.expires <= nowSec()) return sendEncrypted(res, 200, { ok: false, reason: "expired" });
      const dev = await getDeviceRow(deviceId);
      if (dev && dev.banned === true) return sendEncrypted(res, 200, { ok: false, reason: "device_banned" });
      // Nombre del dispositivo (best-effort): nunca debe tumbar el verify.
      // Solo crea fila si viene deviceName.
      if (typeof deviceName === "string" && deviceName.length > 0) {
        try {
          await upsertDevice(deviceId, { name: deviceName });
        } catch {
          // best-effort: p. ej. columna name aún no existe en Supabase
        }
      }
      // Datos para la pantalla de bienvenida + kill de actualización.
      // TODO lo decide el servidor: la app solo muestra lo que viene aquí.
      const cfg = await getConfig();
      const appVersion = typeof payload.appVersion === "number" && payload.appVersion >= 0 ? Math.floor(payload.appVersion) : 1;
      const minAppVersion = parseInt(cfg.min_app_version || "1", 10) || 1;
      const extra = {
        deviceName:
          typeof deviceName === "string" && deviceName.length > 0
            ? deviceName
            : dev && typeof dev.name === "string" && dev.name.length > 0
              ? dev.name
              : deviceId,
        remainingSec: Math.max(0, k.expires - nowSec()),
        channelUrl: cfg.channel_url || "https://whatsapp.com/channel/0029VbA21LMGU3BRRBuHt80k",
        update: {
          required: appVersion < minAppVersion,
          updateUrl: cfg.update_url || "",
          latestVersion: cfg.latest_version || "1",
        },
      };
      // Keys multi-device (max_devices > 1): los amarres viven en key_devices.
      const maxDev = typeof k.max_devices === "number" && k.max_devices > 1 ? Math.floor(k.max_devices) : 1;
      if (maxDev > 1) {
        const rows = await sb("GET", "key_devices", `?key=eq.${encodeURIComponent(key)}&select=device_id`);
        const bound = (rows || []).map((r) => r.device_id);
        if (bound.includes(deviceId)) return sendEncrypted(res, 200, { ok: true, expires: k.expires, reason: "ok", ...extra });
        if (bound.length >= maxDev) return sendEncrypted(res, 200, { ok: false, reason: "device_mismatch" });
        const first = bound.length === 0;
        try {
          await sb("POST", "key_devices", "", { key, device_id: deviceId, bound_at: nowSec() });
        } catch {
          // Carrera con otro device: re-leer y decidir por membresía.
          const rows2 = await sb("GET", "key_devices", `?key=eq.${encodeURIComponent(key)}&select=device_id`);
          const bound2 = (rows2 || []).map((r) => r.device_id);
          if (!bound2.includes(deviceId)) return sendEncrypted(res, 200, { ok: false, reason: "device_mismatch" });
        }
        if (first) {
          await sb("PATCH", "keys", `?key=eq.${encodeURIComponent(key)}`, { device_id: deviceId });
        }
        return sendEncrypted(res, 200, { ok: true, expires: k.expires, reason: first ? "activated" : "ok", ...extra });
      }
      if (k.device_id === null || k.device_id === undefined) {
        await sb("PATCH", "keys", `?key=eq.${encodeURIComponent(key)}`, { device_id: deviceId });
        return sendEncrypted(res, 200, { ok: true, expires: k.expires, reason: "activated", ...extra });
      }
      if (k.device_id !== deviceId) return sendEncrypted(res, 200, { ok: false, reason: "device_mismatch" });
      return sendEncrypted(res, 200, { ok: true, expires: k.expires, reason: "ok", ...extra });
    }

    // ---- /api/report ----
    if (p === "/api/report") {
      const { deviceId, reason, details, deviceName } = payload;
      await sb("POST", "reports", "", {
        device_id: deviceId,
        reason,
        details: details || null,
        created_at: nowSec(),
      });
      const hasName = typeof deviceName === "string" && deviceName.length > 0;
      if (AUTO_BAN_REASONS.has(reason)) {
        // Best-effort: el nombre no altera banned/reason.
        try {
          await upsertDevice(deviceId, hasName ? { banned: true, reason, name: deviceName } : { banned: true, reason });
        } catch {
          await upsertDevice(deviceId, { banned: true, reason });
        }
      } else if (hasName) {
        try {
          await upsertDevice(deviceId, { name: deviceName });
        } catch {
          // best-effort: p. ej. columna name aún no existe en Supabase
        }
      }
      return sendEncrypted(res, 200, { received: true });
    }

    // ---- /api/v3/config ----
    // V3 (Green Play sin KEY): la app pide su config al abrir por el canal
    // cifrado. Todo lo decide el servidor: anuncio en pantalla (prender/
    // apagar + texto), popup de Telegram al abrir (prender/apagar + texto),
    // canales (WhatsApp/Telegram), kill/caducidad de la V3 (independiente
    // del min_app_version de la V1/V2) y ban del dispositivo. Registra el
    // dispositivo (last_seen) y la instalación V3 (registro v3dev:* en la
    // tabla config: versión, primera y última vez, nombre) para contar
    // cuántas personas tienen la V3 instalada. No crea ni toca keys.
    // Config (tabla config): announcement_enabled "1"/"0",
    // announcement_text, telegram_popup_enabled "1"/"0" (default prendido),
    // telegram_popup_text, telegram_url, channel_url, update_url,
    // latest_version_v3, min_app_version_v3 (default 3), v3_kill "1"/"0".
    if (p === "/api/v3/config") {
      const { deviceId, deviceName } = payload;
      if (typeof deviceId !== "string" || deviceId.length === 0) {
        return sendEncrypted(res, 200, { ok: false, reason: "bad_device" });
      }
      const dev = await getDeviceRow(deviceId);
      const cfg = await getConfig();
      const appVersion = typeof payload.appVersion === "number" && payload.appVersion >= 0 ? Math.floor(payload.appVersion) : 3;
      const minV3 = parseInt(cfg.min_app_version_v3 || "3", 10) || 3;
      const banned = !!(dev && dev.banned === true);
      // Registro del dispositivo (best-effort): nunca tumba la config.
      try {
        const patch = {};
        if (typeof deviceName === "string" && deviceName.length > 0) patch.name = deviceName;
        await upsertDevice(deviceId, patch);
      } catch {
        // best-effort: p. ej. columna name aún no existe en Supabase
        try { await upsertDevice(deviceId, {}); } catch {}
      }
      // Registro de instalación V3 (best-effort): una fila v3dev:<deviceId>
      // en config con {v, first, last, name}. first se conserva entre
      // aperturas; last se actualiza. Conteo: /api/admin/v3-count.
      try {
        const regKey = "v3dev:" + deviceId;
        const prevRows = await sb("GET", "config", `?key=eq.${encodeURIComponent(regKey)}&select=*&limit=1`);
        let first = nowSec();
        let prevName = "";
        if (prevRows && prevRows[0]) {
          try {
            const prev = JSON.parse(prevRows[0].value);
            if (typeof prev.first === "number" && prev.first > 0) first = prev.first;
            if (typeof prev.name === "string") prevName = prev.name;
          } catch {}
        }
        const reg = {
          v: appVersion,
          first,
          last: nowSec(),
          name: typeof deviceName === "string" && deviceName.length > 0 ? deviceName : prevName,
        };
        await sb("POST", "config", "", { key: regKey, value: JSON.stringify(reg) }, { Prefer: "resolution=merge-duplicates" });
      } catch {
        // best-effort: el conteo nunca tumba la config
      }
      return sendEncrypted(res, 200, {
        ok: true,
        banned,
        reason: banned ? "device_banned" : "ok",
        deviceName:
          typeof deviceName === "string" && deviceName.length > 0
            ? deviceName
            : dev && typeof dev.name === "string" && dev.name.length > 0
              ? dev.name
              : deviceId,
        channelUrl: cfg.channel_url || "https://whatsapp.com/channel/0029VbA21LMGU3BRRBuHt80k",
        telegramUrl: cfg.telegram_url || "https://t.me/+q3P4TmAXLa83YWIx",
        telegramPopup: {
          enabled: cfg.telegram_popup_enabled !== "0",
          text: cfg.telegram_popup_text || "",
        },
        announcement: {
          enabled: cfg.announcement_enabled === "1",
          text: cfg.announcement_text || "",
        },
        update: {
          required: cfg.v3_kill === "1" || appVersion < minV3,
          updateUrl: cfg.update_url || "",
          latestVersion: cfg.latest_version_v3 || cfg.latest_version || "3",
        },
      });
    }

    // ---- /api/admin/* ----
    if (p.startsWith("/api/admin/")) {
      if (payload.adminSecret !== ADMIN_SECRET) {
        return sendEncrypted(res, 200, { error: "unauthorized" });
      }

      if (p === "/api/admin/create") {
        const days = typeof payload.days === "number" && payload.days > 0 ? payload.days : 30;
        const maxDev = typeof payload.maxDevices === "number" && payload.maxDevices >= 1 && payload.maxDevices <= 999 ? Math.floor(payload.maxDevices) : 1;
        const t = nowSec();
        // key opcional: solo para sembrar una key concreta (p. ej. la de prueba).
        // Sin key se genera una aleatoria como siempre.
        if (payload.key !== undefined && payload.key !== null) {
          const wanted = String(payload.key);
          if (!/^[A-Z2-9]{10}$/.test(wanted)) {
            return sendEncrypted(res, 200, { error: "bad_key" });
          }
          if (await getKeyRow(wanted)) {
            return sendEncrypted(res, 200, { error: "key_exists" });
          }
          await sb("POST", "keys", "", {
            key: wanted,
            active: true,
            expires: t + days * 86400,
            device_id: null,
            banned: false,
            created_at: t,
            max_devices: maxDev,
          });
          return sendEncrypted(res, 200, { key: wanted });
        }
        let key;
        do {
          key = randomKey();
        } while (await getKeyRow(key));
        await sb("POST", "keys", "", {
          key,
          active: true,
          expires: t + days * 86400,
          device_id: null,
          banned: false,
          created_at: t,
          max_devices: maxDev,
        });
        return sendEncrypted(res, 200, { key });
      }

      if (p === "/api/admin/list") {
        const [keyRows, deviceRows, reportRows] = await Promise.all([
          sb("GET", "keys", "?select=*&limit=10000"),
          sb("GET", "devices", "?select=*&limit=10000"),
          sb("GET", "reports", "?select=*&order=id.asc&limit=10000"),
        ]);
        const keys = {};
        for (const r of keyRows || []) keys[r.key] = keyToLegacy(r);
        const devices = {};
        for (const r of deviceRows || []) devices[r.device_id] = deviceToLegacy(r);
        const reports = (reportRows || []).map(reportToLegacy);
        return sendEncrypted(res, 200, { keys, devices, reports });
      }

      if (p === "/api/admin/ban" || p === "/api/admin/unban") {
        const { deviceId } = payload;
        const banned = p === "/api/admin/ban";
        const prev = await getDeviceRow(deviceId);
        await upsertDevice(deviceId, { banned, reason: prev ? prev.reason : null });
        return sendEncrypted(res, 200, { ok: true });
      }

      if (p === "/api/admin/set-active") {
        const { key, active } = payload;
        if (!(await getKeyRow(key))) return sendEncrypted(res, 200, { error: "unknown_key" });
        await sb("PATCH", "keys", `?key=eq.${encodeURIComponent(key)}`, { active: active === true });
        return sendEncrypted(res, 200, { ok: true });
      }

      if (p === "/api/admin/delete-key") {
        const { key } = payload;
        if (!(await getKeyRow(key))) return sendEncrypted(res, 200, { error: "unknown_key" });
        await sb("DELETE", "key_devices", `?key=eq.${encodeURIComponent(key)}`);
        await sb("DELETE", "keys", `?key=eq.${encodeURIComponent(key)}`);
        return sendEncrypted(res, 200, { ok: true });
      }

      // Config del servidor (canal de WhatsApp, kill de actualización, ...).
      if (p === "/api/admin/set-config") {
        const { key: ck, value } = payload;
        if (typeof ck !== "string" || ck.length === 0 || typeof value !== "string") {
          return sendEncrypted(res, 200, { error: "bad_config" });
        }
        await sb("POST", "config", "", { key: ck, value }, { Prefer: "resolution=merge-duplicates" });
        configCacheAt = 0;
        return sendEncrypted(res, 200, { ok: true });
      }

      if (p === "/api/admin/get-config") {
        const rows = await sb("GET", "config", "?select=*");
        const cfg = {};
        for (const r of rows || []) {
          if (typeof r.key === "string" && r.key.startsWith("v3dev:")) continue;
          cfg[r.key] = r.value;
        }
        return sendEncrypted(res, 200, { config: cfg });
      }

      // Conteo de instalaciones V3: dispositivos únicos que han abierto
      // la V3 (registro v3dev:* que escribe /api/v3/config). Devuelve el
      // total, activos en 7 días y la lista (deviceId, nombre, versión,
      // primera y última vez, en epoch segundos).
      if (p === "/api/admin/v3-count") {
        const rows = await sb("GET", "config", "?key=like.v3dev:*&select=*&limit=10000");
        const now = nowSec();
        const devices = [];
        for (const r of rows || []) {
          let reg = {};
          try { reg = JSON.parse(r.value); } catch {}
          devices.push({
            deviceId: String(r.key).slice("v3dev:".length),
            name: typeof reg.name === "string" ? reg.name : "",
            version: typeof reg.v === "number" ? reg.v : null,
            first: typeof reg.first === "number" ? reg.first : null,
            last: typeof reg.last === "number" ? reg.last : null,
          });
        }
        devices.sort((a, b) => (b.last || 0) - (a.last || 0));
        return sendEncrypted(res, 200, {
          ok: true,
          installs: devices.length,
          active7d: devices.filter((d) => d.last && now - d.last <= 7 * 86400).length,
          devices,
        });
      }

      if (p === "/api/admin/delete-config") {
        const { key: ck } = payload;
        if (typeof ck !== "string" || ck.length === 0) {
          return sendEncrypted(res, 200, { error: "bad_config" });
        }
        await sb("DELETE", "config", `?key=eq.${encodeURIComponent(ck)}`);
        configCacheAt = 0;
        return sendEncrypted(res, 200, { ok: true });
      }

      return sendJson(res, 404, { error: "not_found" });
    }

    return sendJson(res, 404, { error: "not_found" });
  } catch (e) {
    console.error(e);
    return sendJson(res, 500, { error: "internal" });
  }
}

module.exports = handler;
