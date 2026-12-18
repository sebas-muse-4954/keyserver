// arena.js — cerebro IA de Países Arena GREEN.
// Endpoints JSON en claro para el APK:
//   POST /arena/chat    {message, context} -> {ok, reply, source}
//   POST /arena/ai-turn {day, playerCountry, countries:[...]} -> {ok, actions, source}
// La API key vive SOLO en el servidor: env GROQ_API_KEY (o secrets.groqApiKey
// en local). Nunca se imprime ni se devuelve. Si no hay key o la IA falla,
// responde el cerebro local determinista para que el juego nunca se caiga.
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

let secrets = {};
try {
  secrets = JSON.parse(fs.readFileSync(path.join(__dirname, "secrets.json"), "utf8"));
} catch {}

const GROQ_MODEL = process.env.GROQ_MODEL || secrets.groqModel || "openai/gpt-oss-120b";

// La key puede venir de env GROQ_API_KEY o, cifrada con AES_KEY, de la tabla
// config de Supabase (clave groq_api_key_enc, formato iv:ct:tag en base64).
// Así vive solo en el servidor sin pasar por el repo ni por el APK.
let groqKeyCache = process.env.GROQ_API_KEY || secrets.groqApiKey || "";
let groqKeyCacheAt = groqKeyCache ? Date.now() : 0;
async function getGroqKey() {
  if (groqKeyCache && Date.now() - groqKeyCacheAt < 300000) return groqKeyCache;
  const supabaseUrl = (process.env.SUPABASE_URL || secrets.supabaseUrl || "").replace(/\/$/, "");
  const supabaseKey = process.env.SUPABASE_SERVICE_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY || secrets.supabaseServiceKey || "";
  const aesKey = Buffer.from(process.env.AES_KEY || secrets.aesKey || "", "hex");
  if (!supabaseUrl || !supabaseKey || aesKey.length !== 32) return groqKeyCache;
  try {
    const res = await fetch(`${supabaseUrl}/rest/v1/config?key=eq.groq_api_key_enc&select=value&limit=1`, {
      headers: { apikey: supabaseKey, Authorization: `Bearer ${supabaseKey}` },
    });
    const rows = await res.json();
    const enc = rows?.[0]?.value;
    if (typeof enc === "string") {
      const [iv, ct, tag] = enc.split(":").map((s) => Buffer.from(s, "base64"));
      const decipher = crypto.createDecipheriv("aes-256-gcm", aesKey, iv);
      decipher.setAuthTag(tag);
      groqKeyCache = Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
      groqKeyCacheAt = Date.now();
    }
  } catch {}
  return groqKeyCache;
}
const ACTIONS = ["trabajar", "minar", "comprar_gente", "comprar_soldados", "comprar_armas", "negociar", "atacar", "pasar"];

// Rate limit simple en memoria por IP (serverless: best-effort).
const hits = new Map();
function rateLimited(ip) {
  const now = Date.now();
  const arr = (hits.get(ip) || []).filter((t) => now - t < 60000);
  arr.push(now);
  hits.set(ip, arr);
  return arr.length > 30;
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
      if (size > 65536) reject(new Error("body_too_big"));
      else chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

const str = (v, max = 80) => (typeof v === "string" ? v.slice(0, max) : "");
const num = (v) => (typeof v === "number" && Number.isFinite(v) ? v : 0);

function cleanCountry(c) {
  if (!c || typeof c !== "object") return null;
  const name = str(c.name || c.country || c.pais, 40);
  if (!name) return null;
  return {
    name,
    money: num(c.money ?? c.dinero),
    people: num(c.people ?? c.gente),
    soldiers: num(c.soldiers ?? c.soldados),
    weapons: num(c.weapons ?? c.armas),
    allies: Array.isArray(c.allies ?? c.aliados) ? (c.allies ?? c.aliados).slice(0, 16).map((a) => str(a, 40)) : [],
    enemies: Array.isArray(c.enemies ?? c.enemigos) ? (c.enemies ?? c.enemigos).slice(0, 16).map((a) => str(a, 40)) : [],
  };
}

// ---- Cerebro local (fallback sin IA) ----
function localAction(c, all, day) {
  const others = all.filter((o) => o.name !== c.name);
  const weakest = [...others].sort((a, b) => a.soldiers + a.weapons - (b.soldiers + b.weapons))[0];
  const richest = [...others].sort((a, b) => b.money - a.money)[0];
  if (c.money < 50) return { action: day % 2 ? "minar" : "trabajar", target: null, thought: "ando pobre, a juntar lana" };
  if (c.people < 20) return { action: "comprar_gente", target: null, thought: "me falta gente, a poblar" };
  if (c.soldiers < 10) return { action: "comprar_soldados", target: null, thought: "sin soldados me comen vivo" };
  if (c.weapons < c.soldiers / 2) return { action: "comprar_armas", target: null, thought: "soldados sin armas no sirven" };
  if (c.allies.length === 0 && richest) return { action: "negociar", target: richest.name, thought: `a hacer vínculo con ${richest.name}` };
  if (weakest && c.soldiers > weakest.soldiers * 1.5 && c.weapons >= 5)
    return { action: "atacar", target: weakest.name, thought: `${weakest.name} se ve débil, a darle` };
  return { action: day % 3 ? "trabajar" : "minar", target: null, thought: "equipo tranquilo, a crecer" };
}

function localTurn(countries, playerCountry, day) {
  return countries
    .filter((c) => c.name !== playerCountry)
    .map((c) => ({ country: c.name, ...localAction(c, countries, day) }));
}

function localChat(message, context) {
  const pais = str(context?.playerCountry || context?.pais || "México", 40);
  const dinero = num(context?.money ?? context?.dinero);
  const soldados = num(context?.soldiers ?? context?.soldados);
  const m = message.toLowerCase();
  if (m.includes("atac")) return `Wey, antes de atacar revisa soldados y armas. ${pais} trae ${soldados} soldados; si el otro trae más, te van a barrer xdd`;
  if (m.includes("dinero") || m.includes("lana") || m.includes("rico")) return `Traes $${dinero}. Mina y trabaja unos días, y no gastes todo en soldados de golpe, equipo tranquilo.`;
  if (m.includes("aliad") || m.includes("negoci")) return `Negocia con el país más rico que no sea tu enemigo, el vínculo te da comercio y te cuida la espalda.`;
  return `Aquí ando, wey. ${pais} va con $${dinero} y ${soldados} soldados. Pregúntame si atacar, negociar o cómo juntar lana.`;
}

// ---- IA (Groq) ----
async function groqChat(system, user, maxTokens = 300) {
  const apiKey = await getGroqKey();
  if (!apiKey) return null;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 12000);
  try {
    const res = await fetch("https://api.groq.com/openai/v1/chat/completions", {
      method: "POST",
      signal: ctrl.signal,
      headers: { Authorization: `Bearer ${apiKey}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        model: GROQ_MODEL,
        temperature: 0.8,
        max_tokens: maxTokens,
        messages: [
          { role: "system", content: system },
          { role: "user", content: user },
        ],
      }),
    });
    if (!res.ok) return null;
    const data = await res.json();
    const text = data?.choices?.[0]?.message?.content;
    return typeof text === "string" && text.trim() ? text.trim() : null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function handleChat(payload) {
  const message = str(payload.message || payload.mensaje, 500);
  const context = payload.context && typeof payload.context === "object" ? payload.context : {};
  if (!message) return { code: 400, body: { ok: false, error: "missing_message" } };
  const ai = await groqChat(
    "Eres el comentarista y cerebro de Países Arena GREEN, un juego de países. Responde en español informal mexicano, corto (máximo 3 frases), divertido, sin insultos fuertes. Usa el contexto del juego si viene.",
    `Contexto: ${JSON.stringify(context).slice(0, 2000)}\nJugador dice: ${message}`
  );
  if (ai) return { code: 200, body: { ok: true, reply: ai.slice(0, 600), source: "ia" } };
  return { code: 200, body: { ok: true, reply: localChat(message, context), source: "local" } };
}

async function handleTurn(payload) {
  const day = Math.max(1, Math.floor(num(payload.day ?? payload.dia)) || 1);
  const playerCountry = str(payload.playerCountry || payload.paisJugador, 40);
  const countries = (Array.isArray(payload.countries ?? payload.paises) ? payload.countries ?? payload.paises : [])
    .slice(0, 16)
    .map(cleanCountry)
    .filter(Boolean);
  if (!countries.length) return { code: 400, body: { ok: false, error: "missing_countries" } };

  const fallback = localTurn(countries, playerCountry, day);
  const aiText = await groqChat(
    "Eres el cerebro de los países en Países Arena GREEN. Responde SOLO JSON válido, sin markdown: {\"actions\":[{\"country\":\"...\",\"action\":\"trabajar|minar|comprar_gente|comprar_soldados|comprar_armas|negociar|atacar|pasar\",\"target\":\"país o null\",\"thought\":\"una línea corta en español informal\"}]}. Una acción por cada país que no sea el del jugador. Sé estratégico: pobres trabajan/minan, sin gente compran gente, débiles se defienden, fuertes pueden atacar al débil, negociar crea aliados.",
    `Día ${day}. País del jugador: ${playerCountry || "?"}. Mundo: ${JSON.stringify(countries)}`,
    900
  );
  if (aiText) {
    try {
      const parsed = JSON.parse(aiText.replace(/^```(?:json)?|```$/g, "").trim());
      const names = new Set(countries.map((c) => c.name));
      const byCountry = new Map();
      for (const a of Array.isArray(parsed.actions) ? parsed.actions : []) {
        const country = str(a?.country, 40);
        if (!names.has(country) || country === playerCountry) continue;
        byCountry.set(country, {
          country,
          action: ACTIONS.includes(a.action) ? a.action : "pasar",
          target: names.has(str(a.target, 40)) && a.target !== country ? str(a.target, 40) : null,
          thought: str(a.thought, 120) || "a pensarle",
        });
      }
      // Rellena con cerebro local los países que la IA haya omitido.
      const actions = fallback.map((f) => byCountry.get(f.country) || f);
      return { code: 200, body: { ok: true, day, actions, source: "ia" } };
    } catch {}
  }
  return { code: 200, body: { ok: true, day, actions: fallback, source: "local" } };
}

// Devuelve true si la ruta era de Arena (ya respondió), false si no.
async function arenaHandler(req, res, p) {
  if (!p.startsWith("/arena/")) return false;
  if (req.method === "GET" && p === "/arena/health") {
    sendJson(res, 200, { ok: true, service: "paises-arena-green", ia: Boolean(await getGroqKey()) });
    return true;
  }
  if (req.method !== "POST" || (p !== "/arena/chat" && p !== "/arena/ai-turn")) {
    sendJson(res, 404, { ok: false, error: "not_found" });
    return true;
  }
  const ip = String(req.headers["x-forwarded-for"] || req.socket?.remoteAddress || "?").split(",")[0].trim();
  if (rateLimited(ip)) {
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
  const { code, body } = p === "/arena/chat" ? await handleChat(payload) : await handleTurn(payload);
  sendJson(res, code, body);
  return true;
}

module.exports = { arenaHandler, handleChat, handleTurn, localTurn, ACTIONS };
