// Siembra la key de prueba FPQ4ALEA6B (30 días) vía la API del servidor,
// verifica que /api/verify la reconoce como activable y la deja SIN device
// amarrado (el verify de prueba amarra el device, así que se resetea
// device_id a null directo en Supabase como limpieza del test).
// Uso: node seed.js [BASE_URL]   (por defecto http://127.0.0.1:8081)
const crypto = require("crypto");
const fs = require("fs");

const BASE = process.argv[2] || "http://127.0.0.1:8081";
const secrets = JSON.parse(fs.readFileSync(__dirname + "/secrets.json", "utf8"));
const AES_KEY = Buffer.from(secrets.aesKey, "hex");
const ADMIN = secrets.adminSecret;
const SB_URL = secrets.supabaseUrl;
const SB_KEY = secrets.supabaseServiceKey;
const SEED_KEY = "FPQ4ALEA6B";
const PROBE_DEVICE = "SEED-PROBE-001";

function enc(obj) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", AES_KEY, iv);
  const ct = Buffer.concat([c.update(JSON.stringify(obj), "utf8"), c.final()]);
  return JSON.stringify({ iv: iv.toString("base64"), ct: ct.toString("base64"), tag: c.getAuthTag().toString("base64") });
}

function dec(body) {
  const env = JSON.parse(body);
  const d = crypto.createDecipheriv("aes-256-gcm", AES_KEY, Buffer.from(env.iv, "base64"));
  d.setAuthTag(Buffer.from(env.tag, "base64"));
  return JSON.parse(Buffer.concat([d.update(Buffer.from(env.ct, "base64")), d.final()]).toString("utf8"));
}

async function call(path, payload) {
  const res = await fetch(BASE + path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: enc(payload),
  });
  const text = await res.text();
  let out;
  try { out = dec(text); } catch { out = { _raw: text, _status: res.status }; }
  return { status: res.status, body: out };
}

let pass = 0, fail = 0;
function check(name, cond, detail) {
  if (cond) { pass++; console.log("  PASS:", name, detail !== undefined ? JSON.stringify(detail) : ""); }
  else { fail++; console.log("  FAIL:", name, detail !== undefined ? JSON.stringify(detail) : ""); }
}

(async () => {
  console.log("Base:", BASE, "| Key:", SEED_KEY);

  // 1. Crear la key concreta vía admin/create (30 días)
  const c = await call("/api/admin/create", { adminSecret: ADMIN, days: 30, key: SEED_KEY });
  const created = c.body.key === SEED_KEY;
  const existed = c.body.error === "key_exists";
  check("seed: key creada (o ya existía)", created || existed, c.body);

  // 2. Estado inicial: activa, sin device, no baneada
  const list1 = await call("/api/admin/list", { adminSecret: ADMIN });
  const k1 = list1.body.keys && list1.body.keys[SEED_KEY];
  check("seed: existe, activa, sin device, no baneada",
    !!k1 && k1.active === true && k1.deviceId === null && k1.banned === false && k1.expires > Math.floor(Date.now() / 1000), k1);

  // 3. Verify la reconoce como activable (esto la amarra al probe device)
  const v = await call("/api/verify", { key: SEED_KEY, deviceId: PROBE_DEVICE });
  check("verify FPQ4ALEA6B -> activated", v.body.ok === true && v.body.reason === "activated", v.body);

  // 4. Limpieza: desamarrar el device directo en Supabase (test, no es API pública)
  const r = await fetch(`${SB_URL}/rest/v1/keys?key=eq.${SEED_KEY}`, {
    method: "PATCH",
    headers: { apikey: SB_KEY, Authorization: `Bearer ${SB_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify({ device_id: null }),
  });
  check("cleanup: device_id reseteado a null en Supabase", r.status === 204, { status: r.status });

  // 5. Estado final: sin device amarrado
  const list2 = await call("/api/admin/list", { adminSecret: ADMIN });
  const k2 = list2.body.keys && list2.body.keys[SEED_KEY];
  check("seed final: FPQ4ALEA6B activa y SIN device", !!k2 && k2.active === true && k2.deviceId === null && k2.banned === false, k2);

  console.log(`\nResultado: ${pass} PASS, ${fail} FAIL`);
  process.exit(fail ? 1 : 0);
})();
