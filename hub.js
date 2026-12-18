// hub.js — GREEN Hub: catálogo de APKs de Sebas (bots de WhatsApp, juegos
// locales y juegos en línea) con seguridad desde el servidor.
//   GET  /hub/health  -> {ok, service:"green-hub"}
//   GET  /hub/catalog -> {ok, apps:[...]}  (semilla + aprobadas en Supabase)
//   POST /hub/publish -> valida y guarda PENDIENTE de revisión, nunca publica
//                        directo. Nada de secretos en respuestas ni logs.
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

const SEED = [
  {
    id: "paises-arena-green",
    name: "Países Arena GREEN",
    category: "online",
    version: "6.0",
    description:
      "Mini mundo abierto con 16 países: trabaja, mina, compra gente, soldados y armas, negocia cara a cara con presidentes IA, ataca con aviones y tanques, camina por tu ciudad y mira países destruirse y reconstruirse. IA en el servidor, sin key en el teléfono.",
    author: "Sebas / GREEN",
    size: 61956,
    downloadUrl:
      "https://raw.githubusercontent.com/sebas-muse-4954/keyserver/main/apps/PaisesArena-GREEN-v6.apk",
    icon: "🌎",
  },
  {
    id: "chispita-bot",
    name: "Chispita Bot WhatsApp",
    category: "bots",
    version: "1.69",
    description:
      "Bot de WhatsApp de Sebas: IA, stickers con sonido y 3D, descargas de TikTok/Facebook, carrusel, licencias con tarjeta QR. Corre en la nube de GREEN, no se descarga: se usa en los grupos autorizados con tarjeta de licencia.",
    author: "Sebas / GREEN",
    size: 0,
    downloadUrl: "",
    icon: "🤖",
    note: "Corre en la nube, sin descarga",
  },
  {
    id: "green-hub",
    name: "GREEN Hub",
    category: "local",
    version: "1.0",
    description:
      "Esta tienda: catálogo de bots de WhatsApp, juegos locales y juegos en línea de Sebas, con info y descarga de cada APK. Publica tu app y queda pendiente de revisión en el servidor.",
    author: "Sebas / GREEN",
    size: 0,
    downloadUrl: "",
    icon: "🟢",
    note: "Ya la tienes instalada",
  },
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

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size > 16384) reject(new Error("body_too_big"));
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
    downloadUrl,
    icon: str(a.icon, 8) || (category === "bots" ? "🤖" : category === "local" ? "🎮" : "🌐"),
    ...(a.note ? { note: str(a.note, 80) } : {}),
  };
}

async function handleCatalog() {
  let approved = [];
  const raw = await configGet("hub_catalog");
  if (raw) {
    try {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) approved = parsed.map(cleanApp).filter(Boolean);
    } catch {}
  }
  const seen = new Set(SEED.map((a) => a.id));
  const apps = [...SEED, ...approved.filter((a) => !seen.has(a.id))];
  return { code: 200, body: { ok: true, apps } };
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

async function hubHandler(req, res, p) {
  if (!p.startsWith("/hub/")) return false;
  const ip = String(req.headers["x-forwarded-for"] || req.socket?.remoteAddress || "?").split(",")[0].trim();

  if (req.method === "GET" && p === "/hub/health") {
    sendJson(res, 200, { ok: true, service: "green-hub" });
    return true;
  }
  if (req.method === "GET" && p === "/hub/catalog") {
    if (rateLimited("cat:" + ip, 60)) {
      sendJson(res, 429, { ok: false, error: "rate_limited" });
      return true;
    }
    const { code, body } = await handleCatalog();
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

module.exports = { hubHandler, handleCatalog, handlePublish, SEED, CATEGORIES };
