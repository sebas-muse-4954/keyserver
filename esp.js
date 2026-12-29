// esp.js — ESP GRANNY: el APK manda la captura, el servidor pregunta a
// Groq vision con las APIs guardadas en Supabase config (esp_groq_keys)
// y devuelve {found,x,y}. Las APIs nunca van en el APK ni en git.
const ESP_TOKEN = "esp-911a875bb7e19025c9a394818a363be7";
const MODEL = "qwen/qwen3.8-27b";
const MAX_BODY = 2 * 1024 * 1024;

const hits = new Map();
function rateLimited(ip, maxPerMin) {
  const now = Date.now();
  const arr = (hits.get(ip) || []).filter((t) => now - t < 60000);
  if (arr.length >= maxPerMin) { hits.set(ip, arr); return true; }
  arr.push(now); hits.set(ip, arr);
  if (hits.size > 5000) hits.clear();
  return false;
}

function sendJson(res, code, obj) {
  res.writeHead(code, { "Content-Type": "application/json" });
  res.end(JSON.stringify(obj));
}

function readBodyLimit(req, max) {
  return new Promise((resolve, reject) => {
    const chunks = []; let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size > max) { reject(new Error("body_too_big")); req.destroy(); return; }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

let keysCache = null, keysCacheAt = 0;
async function groqKeys(sb) {
  if (keysCache && Date.now() - keysCacheAt < 60000) return keysCache;
  const rows = await sb("GET", "config", "?key=eq.esp_groq_keys&select=value&limit=1");
  const raw = rows && rows[0] ? rows[0].value : "";
  let keys = [];
  try {
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) keys = parsed.filter((k) => typeof k === "string" && k);
  } catch { /* no es JSON */ }
  if (!keys.length && typeof raw === "string") keys = raw.split(":").map((s) => s.trim()).filter(Boolean);
  keysCache = keys; keysCacheAt = Date.now();
  return keys;
}

async function preguntarGroq(sb, imageB64, mode) {
  const keys = await groqKeys(sb);
  if (!keys.length) throw new Error("sin_keys");
  const body = {
    model: MODEL,
    temperature: 0,
    max_tokens: 80,
    messages: [{
      role: "user",
      content: [
        { type: "text", text: mode === "arena"
          ? "This is a screenshot from a game. Find the main enemy character, monster or opponent figure visible on screen, even if small or far away. Look carefully at the whole image. Ignore the yellow grid lines and numbers, the player HUD, buttons and scenery. Use the yellow grid numbers to locate it precisely: vertical lines are x, horizontal lines are y, both 0-1000. Reply ONLY with JSON: {\"found\":true,\"x\":500,\"y\":500} where x and y are its center in 0-1000 coordinates. If no enemy figure is visible reply {\"found\":false}. No other text."
          : "This is a screenshot from the horror game Granny. Find Granny, the old woman enemy character, if she is visible, even if small or far away. Ignore the yellow grid lines and numbers. Use the yellow grid numbers to locate her precisely: vertical lines are x, horizontal lines are y, both 0-1000. Reply ONLY with JSON: {\"found\":true,\"x\":500,\"y\":500} where x and y are her center in 0-1000 coordinates. If she is not visible reply {\"found\":false}. No other text." },
        { type: "image_url", image_url: { url: "data:image/jpeg;base64," + imageB64 } },
      ],
    }],
  };
  let lastErr = null;
  for (const key of keys) {
    try {
      const res = await fetch("https://api.groq.com/openai/v1/chat/completions", {
        method: "POST",
        headers: { Authorization: "Bearer " + key, "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      if (!res.ok) { lastErr = new Error("groq_http_" + res.status); continue; }
      const json = await res.json();
      const txt = json?.choices?.[0]?.message?.content || "";
      const s = txt.indexOf("{"), e = txt.lastIndexOf("}");
      if (s < 0 || e <= s) { lastErr = new Error("groq_sin_json"); continue; }
      const r = JSON.parse(txt.slice(s, e + 1));
      if (r.found) {
        const x = Math.max(0, Math.min(1000, Math.round(Number(r.x) || 500)));
        const y = Math.max(0, Math.min(1000, Math.round(Number(r.y) || 500)));
        return { ok: true, found: true, x, y };
      }
      return { ok: true, found: false };
    } catch (err) { lastErr = err; }
  }
  throw lastErr || new Error("groq_fallo");
}

async function geminiKey(sb) {
  const rows = await sb("GET", "config", "?key=eq.esp_gemini_key&select=value&limit=1");
  return rows && rows[0] ? String(rows[0].value || "") : "";
}
async function preguntarGemini(sb, imageB64, mode) {
  const key = await geminiKey(sb);
  if (!key) return null;
  const prompt = mode === "arena"
    ? "Detect the enemy character figure in this game screenshot. It may be a person, monster, opponent or character, even if small or far. Ignore HUD, buttons, grid lines, scenery, and especially the player own character, hands, weapon and avatar portrait. The enemy is a different character standing in the game world. Reply ONLY JSON {\"found\":true,\"box_2d\":[ymin,xmin,ymax,xmax],\"points\":{\"head\":[x,y],\"neck\":[x,y],\"shoulder_l\":[x,y],\"shoulder_r\":[x,y],\"elbow_l\":[x,y],\"elbow_r\":[x,y],\"hand_l\":[x,y],\"hand_r\":[x,y],\"hip_l\":[x,y],\"hip_r\":[x,y],\"knee_l\":[x,y],\"knee_r\":[x,y],\"foot_l\":[x,y],\"foot_r\":[x,y]}} with all coordinates normalized 0-1000, estimating body joints even if partly hidden, or {\"found\":false} if none."
    : "Detect Granny, the old woman enemy character figure, in this game screenshot, even if small or far. Ignore HUD, buttons and grid lines. Reply ONLY JSON {\"found\":true,\"box_2d\":[ymin,xmin,ymax,xmax],\"points\":{\"head\":[x,y],\"neck\":[x,y],\"shoulder_l\":[x,y],\"shoulder_r\":[x,y],\"elbow_l\":[x,y],\"elbow_r\":[x,y],\"hand_l\":[x,y],\"hand_r\":[x,y],\"hip_l\":[x,y],\"hip_r\":[x,y],\"knee_l\":[x,y],\"knee_r\":[x,y],\"foot_l\":[x,y],\"foot_r\":[x,y]}} with all coordinates normalized 0-1000, estimating body joints even if partly hidden, or {\"found\":false} if she is not visible.";
  const res = await fetch("https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent", {
    method: "POST",
    headers: { "Content-Type": "application/json", "x-goog-api-key": key },
    body: JSON.stringify({ contents: [{ parts: [{ text: prompt }, { inline_data: { mime_type: "image/jpeg", data: imageB64 } }] }], generationConfig: { temperature: 0 } }),
  });
  if (!res.ok) throw new Error("gemini_http_" + res.status);
  const json = await res.json();
  const txt = json?.candidates?.[0]?.content?.parts?.map((x) => x.text || "").join("") || "";
  const s = txt.indexOf("{"), e = txt.lastIndexOf("}");
  if (s < 0 || e <= s) throw new Error("gemini_sin_json");
  const r = JSON.parse(txt.slice(s, e + 1));
  if (r.found && Array.isArray(r.box_2d) && r.box_2d.length === 4) {
    const [ymin, xmin, ymax, xmax] = r.box_2d.map((n) => Math.max(0, Math.min(1000, Math.round(Number(n) || 0))));
    return { ok: true, found: true, x: Math.round((xmin + xmax) / 2), y: Math.round((ymin + ymax) / 2), box: [ymin, xmin, ymax, xmax], points: r.points || null, ia: "gemini" };
  }
  return { ok: true, found: false, ia: "gemini" };
}

async function espHandler(req, res, p, sb) {
  if (req.method === "GET" && p === "/esp/health") {
    sendJson(res, 200, { ok: true, service: "esp-granny" });
    return true;
  }

  if (req.method === "GET" && p === "/esp/setup") {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(`<!doctype html><meta name=viewport content="width=device-width,initial-scale=1"><body style="background:#000;color:#0f8;font-family:sans-serif;padding:24px"><h2>ESP - meter key de Gemini</h2><p>Pega tu API key y el codigo que te dio LIB2 MODS.</p><input id=k type=password placeholder="API key de Gemini" style="width:100%;padding:14px;font-size:18px"><br><br><input id=c placeholder="Codigo" style="width:100%;padding:14px;font-size:18px"><br><br><button onclick="enviar()" style="width:100%;padding:16px;font-size:20px;background:#0f8;border:0">GUARDAR</button><p id=m></p><script>async function enviar(){let r=await fetch('/esp/set-gemini-key',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({key:document.getElementById('k').value.trim(),code:document.getElementById('c').value.trim()})});let j=await r.json();document.getElementById('m').textContent=j.ok?'✅ Guardada, ya puedes cerrar':'❌ '+(j.error||'error')}</script></body>`);
    return true;
  }
  if (req.method === "POST" && p === "/esp/set-gemini-key") {
    let payload;
    try { payload = JSON.parse(await readBodyLimit(req, 10000)); } catch { sendJson(res, 400, { ok: false, error: "bad_body" }); return true; }
    const rows = await sb("GET", "config", "?key=eq.esp_setup_code&select=value&limit=1");
    const code = rows && rows[0] ? String(rows[0].value || "") : "";
    if (!code || payload.code !== code) { sendJson(res, 401, { ok: false, error: "codigo_malo" }); return true; }
    if (!payload.key || payload.key.length < 20) { sendJson(res, 400, { ok: false, error: "key_mala" }); return true; }
    await sb("POST", "config", "?on_conflict=key", [{ key: "esp_gemini_key", value: payload.key }], { Prefer: "resolution=merge-duplicates" });
    await sb("DELETE", "config", "?key=eq.esp_setup_code");
    sendJson(res, 200, { ok: true });
    return true;
  }
  if (!(req.method === "POST" && p === "/esp/granny")) return false;
  const ip = String(req.headers["x-forwarded-for"] || req.socket?.remoteAddress || "?").split(",")[0].trim();
  if (req.headers["x-esp-token"] !== ESP_TOKEN) {
    sendJson(res, 401, { ok: false, error: "token" });
    return true;
  }
  if (rateLimited("esp:" + ip, 40)) {
    sendJson(res, 429, { ok: false, error: "rate_limited" });
    return true;
  }
  let payload;
  try {
    payload = JSON.parse(await readBodyLimit(req, MAX_BODY));
  } catch (err) {
    sendJson(res, err.message === "body_too_big" ? 413 : 400, { ok: false, error: "bad_body" });
    return true;
  }
  const image = payload && typeof payload.image === "string" ? payload.image : "";
  if (!image || image.length > 1500000 || !/^[A-Za-z0-9+/=]+$/.test(image)) {
    sendJson(res, 400, { ok: false, error: "bad_image" });
    return true;
  }
  try {
    const mode = payload && payload.mode === "arena" ? "arena" : "granny";
    let r = null;
    try { r = await preguntarGemini(sb, image, mode); } catch { r = null; }
    if (!r) r = await preguntarGroq(sb, image, mode);
    sendJson(res, 200, r);
  } catch {
    sendJson(res, 502, { ok: false, error: "ia_no_respondio" });
  }
  return true;
}

module.exports = { espHandler };
