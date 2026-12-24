// granny.js — ModuloGranny-GREEN v2 (aislado de X-DRIVE/Monetag).
// Offsets SOLO tras key valida: cifrados (AES-256-GCM) en granny-data.json
// con clave HKDF de AES_KEY (solo env del servidor). Nunca en claro en el
// repo ni en el APK.
// Flujo: POST /granny-mod/challenge -> nonce firmado, 120 s, un solo uso.
//        POST /granny-mod/login {nonce, proof, hwid}
//        proof = HMAC-SHA256(key=SHA256("granny-mod-v2\0"+key),
//                            msg=nonce+"."+hwid)
// Key amarrada al primer hwid (config granny2_device). Kill global:
// config granny2_kill=1 o env GRANNY_MOD_KILL=1. Key revocada:
// config granny2_revoked=1. Todo eso solo se escribe con service_role.
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

let secrets = {};
try {
  secrets = JSON.parse(fs.readFileSync(path.join(__dirname, "secrets.json"), "utf8"));
} catch {}
const AES_KEY = Buffer.from(process.env.AES_KEY || secrets.aesKey || "", "hex");

let cached = null;
function loadGranny() {
  if (cached) return cached;
  if (AES_KEY.length !== 32) throw new Error("granny: falta AES_KEY");
  const blob = JSON.parse(fs.readFileSync(path.join(__dirname, "granny-data.json"), "utf8"));
  const serverKey = Buffer.from(
    crypto.hkdfSync("sha256", AES_KEY, Buffer.from("granny-mod-v2"), "granny-mod-v2-blob", 32)
  );
  const decipher = crypto.createDecipheriv("aes-256-gcm", serverKey, Buffer.from(blob.iv, "base64"));
  decipher.setAuthTag(Buffer.from(blob.tag, "base64"));
  const plain = Buffer.concat([
    decipher.update(Buffer.from(blob.ct, "base64")),
    decipher.final(),
  ]).toString("utf8");
  const data = JSON.parse(plain);
  if (!data.credHash || !Array.isArray(data.offsets) || data.offsets.length !== 27) {
    throw new Error("granny: blob invalido");
  }
  cached = { ...data, serverKey };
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

async function configValue(sb, key) {
  const rows = await sb("GET", "config", "?key=eq." + encodeURIComponent(key) + "&select=value&limit=1");
  return rows && rows[0] ? rows[0].value : null;
}

async function grannyHandler(req, res, p, sb) {
  if (!p.startsWith("/granny-mod/")) return false;
  try {
    if (process.env.GRANNY_MOD_KILL === "1") return sendJson(res, 503, { ok: false }), true;
    try {
      if ((await configValue(sb, "granny2_kill")) === "1") return sendJson(res, 503, { ok: false }), true;
      if ((await configValue(sb, "granny2_revoked")) === "1") return sendJson(res, 503, { ok: false }), true;
    } catch {
      return sendJson(res, 503, { ok: false }), true; // falla cerrado
    }
    const g = loadGranny();
    const ip = clientIp(req);

    if (req.method === "POST" && p === "/granny-mod/challenge") {
      if (rateLimited(ip, "gch", 30)) return sendJson(res, 429, { ok: false }), true;
      const exp = Math.floor(Date.now() / 1000) + 120;
      const payload = crypto.randomBytes(18).toString("base64url") + "." + exp;
      const sig = crypto.createHmac("sha256", g.serverKey).update("gnonce:" + payload).digest("base64url");
      return sendJson(res, 200, { ok: true, nonce: payload + "." + sig }), true;
    }

    if (req.method === "POST" && p === "/granny-mod/login") {
      if (rateLimited(ip, "glogin", 10)) return sendJson(res, 429, { ok: false }), true;
      let body = {};
      try { body = JSON.parse(await readBody(req)); } catch {}
      const nonce = typeof body.nonce === "string" ? body.nonce : "";
      const proof = typeof body.proof === "string" ? body.proof.toLowerCase() : "";
      const hwid = typeof body.hwid === "string" ? body.hwid.toLowerCase() : "";
      const fail = () => (sendJson(res, 401, { ok: false }), true);
      if (!/^[0-9a-f]{64}$/.test(hwid)) return fail();

      const parts = nonce.split(".");
      if (parts.length !== 3) return fail();
      const payload = parts[0] + "." + parts[1];
      const exp = parseInt(parts[1], 10);
      if (!exp || exp < Math.floor(Date.now() / 1000)) return fail();
      const expectedSig = crypto.createHmac("sha256", g.serverKey).update("gnonce:" + payload).digest("base64url");
      const sigBuf = Buffer.from(parts[2]);
      const expBuf = Buffer.from(expectedSig);
      if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return fail();

      const nonceKey = "granny2nonce:" + crypto.createHash("sha256").update(nonce).digest("hex");
      try {
        await sb("POST", "config", "", { key: nonceKey, value: String(exp) });
      } catch {
        return fail(); // replay o error: cerrado
      }

      const expectedProof = crypto
        .createHmac("sha256", Buffer.from(g.credHash, "hex"))
        .update(nonce + "." + hwid)
        .digest("hex");
      const proofBuf = Buffer.from(proof);
      const expectedBuf = Buffer.from(expectedProof);
      if (proofBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(proofBuf, expectedBuf)) return fail();

      // Amarre a 1 dispositivo: el primer hwid queda; otro distinto falla.
      try {
        const bound = await configValue(sb, "granny2_device");
        if (!bound) {
          await sb("POST", "config", "", { key: "granny2_device", value: hwid });
          const bound2 = await configValue(sb, "granny2_device");
          if (bound2 !== hwid) return fail();
        } else if (bound !== hwid) {
          return fail();
        }
      } catch {
        return fail();
      }

      return sendJson(res, 200, { ok: true, offsets: g.offsets }), true;
    }

    return sendJson(res, 404, { ok: false }), true;
  } catch {
    return sendJson(res, 500, { ok: false }), true;
  }
}

module.exports = { grannyHandler };
