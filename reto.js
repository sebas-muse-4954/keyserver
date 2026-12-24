// reto.js — Reto GREEN CTF v4 (juguete, aislado de X-DRIVE/Monetag).
// 1 usuario + 1 KEY del reto. La credencial y la flag NO viven en el APK
// ni en claro en el repo: van cifradas (AES-256-GCM) en reto-data.json con
// una clave derivada (HKDF) de AES_KEY, que solo existe en env del servidor.
// Flujo: POST /reto-green/challenge -> nonce firmado, 120 s, un solo uso.
//        POST /reto-green/login {nonce, proof, cert}
//        proof = HMAC-SHA256(key=SHA256(usuario\0key), msg=nonce+"."+cert)
// La flag solo sale con proof correcto y cert del APK original.
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

let secrets = {};
try {
  secrets = JSON.parse(fs.readFileSync(path.join(__dirname, "secrets.json"), "utf8"));
} catch {}
const AES_KEY = Buffer.from(process.env.AES_KEY || secrets.aesKey || "", "hex");

let cached = null;
function loadReto() {
  if (cached) return cached;
  if (AES_KEY.length !== 32) throw new Error("reto: falta AES_KEY");
  const blob = JSON.parse(fs.readFileSync(path.join(__dirname, "reto-data.json"), "utf8"));
  const serverKey = Buffer.from(
    crypto.hkdfSync("sha256", AES_KEY, Buffer.from("reto-green-v4"), "reto-green-v4-blob", 32)
  );
  const decipher = crypto.createDecipheriv("aes-256-gcm", serverKey, Buffer.from(blob.iv, "base64"));
  decipher.setAuthTag(Buffer.from(blob.tag, "base64"));
  const plain = Buffer.concat([
    decipher.update(Buffer.from(blob.ct, "base64")),
    decipher.final(),
  ]).toString("utf8");
  const data = JSON.parse(plain);
  cached = { ...data, certSha256: blob.certSha256 || "", serverKey };
  return cached;
}

function sendJson(res, code, obj) {
  res.writeHead(code, { "Content-Type": "application/json", "Cache-Control": "no-store" });
  res.end(JSON.stringify(obj));
}

function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size <= 8192) chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", () => resolve(""));
  });
}

// Rate-limit en memoria por IP (suficiente para el reto; el nonce de un
// solo uso y el proof HMAC son la barrera real).
const hits = new Map();
function rateLimited(ip, bucket, limit) {
  const now = Date.now();
  const k = bucket + ":" + ip;
  const arr = (hits.get(k) || []).filter((t) => now - t < 60000);
  arr.push(now);
  hits.set(k, arr);
  if (hits.size > 5000) hits.clear();
  return arr.length > limit;
}

function clientIp(req) {
  const xff = req.headers["x-forwarded-for"];
  if (typeof xff === "string" && xff.length) return xff.split(",")[0].trim();
  return req.socket && req.socket.remoteAddress ? req.socket.remoteAddress : "?";
}

async function retoHandler(req, res, p, sb) {
  if (!p.startsWith("/reto-green/")) return false;
  try {
    // Kill switch nuestro: env RETO_GREEN_KILL=1 o config reto4_kill=1
    // (tabla config de Supabase, solo escribible con service_role/admin).
    // Al activarse, el reto deja de validar y responde genérico.
    if (process.env.RETO_GREEN_KILL === "1") return sendJson(res, 503, { ok: false }), true;
    try {
      const rows = await sb("GET", "config", "?key=eq.reto4_kill&select=value&limit=1");
      if (rows && rows[0] && rows[0].value === "1") return sendJson(res, 503, { ok: false }), true;
    } catch {
      return sendJson(res, 503, { ok: false }), true;
    }
    const reto = loadReto();
    const ip = clientIp(req);

    if (req.method === "POST" && p === "/reto-green/challenge") {
      if (rateLimited(ip, "ch", 30)) return sendJson(res, 429, { ok: false }), true;
      const exp = Math.floor(Date.now() / 1000) + 120;
      const payload = crypto.randomBytes(18).toString("base64url") + "." + exp;
      const sig = crypto.createHmac("sha256", reto.serverKey).update("nonce:" + payload).digest("base64url");
      return sendJson(res, 200, { ok: true, nonce: payload + "." + sig }), true;
    }

    if (req.method === "POST" && p === "/reto-green/login") {
      if (rateLimited(ip, "login", 10)) return sendJson(res, 429, { ok: false }), true;
      let body = {};
      try { body = JSON.parse(await readBody(req)); } catch {}
      const nonce = typeof body.nonce === "string" ? body.nonce : "";
      const proof = typeof body.proof === "string" ? body.proof.toLowerCase() : "";
      const cert = typeof body.cert === "string" ? body.cert.toLowerCase() : "";
      const fail = () => (sendJson(res, 401, { ok: false }), true);

      const parts = nonce.split(".");
      if (parts.length !== 3) return fail();
      const payload = parts[0] + "." + parts[1];
      const exp = parseInt(parts[1], 10);
      if (!exp || exp < Math.floor(Date.now() / 1000)) return fail();
      const expectedSig = crypto.createHmac("sha256", reto.serverKey).update("nonce:" + payload).digest("base64url");
      const sigBuf = Buffer.from(parts[2]);
      const expBuf = Buffer.from(expectedSig);
      if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return fail();

      // Un solo uso: registrar el nonce en config; si ya existe, PostgREST
      // rechaza el insert por PK duplicada y el login falla cerrado.
      const nonceKey = "reto4nonce:" + crypto.createHash("sha256").update(nonce).digest("hex");
      try {
        await sb("POST", "config", "", { key: nonceKey, value: String(exp) });
      } catch {
        return fail();
      }

      if (!reto.certSha256 || cert !== reto.certSha256) return fail();
      const expectedProof = crypto
        .createHmac("sha256", Buffer.from(reto.credHash, "hex"))
        .update(nonce + "." + cert)
        .digest("hex");
      const proofBuf = Buffer.from(proof);
      const expectedBuf = Buffer.from(expectedProof);
      if (proofBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(proofBuf, expectedBuf)) return fail();

      return sendJson(res, 200, { ok: true, flag: reto.flag }), true;
    }

    return sendJson(res, 404, { ok: false }), true;
  } catch {
    return sendJson(res, 500, { ok: false }), true;
  }
}

module.exports = { retoHandler };
