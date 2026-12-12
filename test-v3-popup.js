// Test del popup Telegram + registro de instalaciones V3.
// Contra el handler local (Supabase real) o producción si se pasa baseUrl.
// Crea un device de prueba y lo borra al final (devices + registro v3dev:*).
const crypto = require("crypto");
const { spawn } = require("child_process");
const fs = require("fs");

const secrets = JSON.parse(fs.readFileSync(__dirname + "/secrets.json", "utf8"));
const AES_KEY = Buffer.from(secrets.aesKey, "hex");
const BASE = process.argv[2] || "http://127.0.0.1:18099";
const TEST_DEVICE = "v3-popup-test-device";

function enc(obj) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", AES_KEY, iv);
  const ct = Buffer.concat([c.update(JSON.stringify(obj), "utf8"), c.final()]);
  return JSON.stringify({ iv: iv.toString("base64"), ct: ct.toString("base64"), tag: c.getAuthTag().toString("base64") });
}
function dec(body) {
  const e = JSON.parse(body);
  const d = crypto.createDecipheriv("aes-256-gcm", AES_KEY, Buffer.from(e.iv, "base64"));
  d.setAuthTag(Buffer.from(e.tag, "base64"));
  return JSON.parse(Buffer.concat([d.update(Buffer.from(e.ct, "base64")), d.final()]).toString("utf8"));
}
async function post(path, obj) {
  const res = await fetch(BASE + path, { method: "POST", headers: { "Content-Type": "application/json" }, body: enc(obj) });
  const text = await res.text();
  try { return { status: res.status, data: dec(text) }; }
  catch { return { status: res.status, data: text.slice(0, 200) }; }
}
async function sbDelete(path) {
  const url = secrets.supabaseUrl.replace(/\/$/, "") + "/rest/v1/" + path;
  const r = await fetch(url, { method: "DELETE", headers: { apikey: secrets.supabaseServiceKey, Authorization: "Bearer " + secrets.supabaseServiceKey } });
  return r.status;
}

(async () => {
  let server = null;
  if (BASE.includes("127.0.0.1")) {
    server = spawn("node", ["server.js"], { cwd: __dirname, env: { ...process.env, PORT: "18099", HOST: "127.0.0.1" } });
    await new Promise(r => setTimeout(r, 1500));
  }
  try {
    console.log("health:", await (await fetch(BASE + "/health")).text());
    const cfg = await post("/api/v3/config", { deviceId: TEST_DEVICE, deviceName: "V3 Popup Test", appVersion: 3 });
    console.log("v3/config:", cfg.status, JSON.stringify(cfg.data));
    const cnt = await post("/api/admin/v3-count", { adminSecret: secrets.adminSecret });
    console.log("v3-count:", cnt.status, "installs=" + cnt.data.installs, "active7d=" + cnt.data.active7d,
      "testDeviceInList=" + (cnt.data.devices || []).some(d => d.deviceId === TEST_DEVICE));
    const ver = await post("/api/verify", { key: "ZZZZZZZZZZ", deviceId: TEST_DEVICE, appVersion: 2 });
    console.log("verify key falsa (V2 intacto):", ver.status, JSON.stringify(ver.data));
  } finally {
    console.log("cleanup devices: HTTP", await sbDelete("devices?device_id=eq." + encodeURIComponent(TEST_DEVICE)));
    console.log("cleanup registro: HTTP", await sbDelete("config?key=eq." + encodeURIComponent("v3dev:" + TEST_DEVICE)));
    if (server) server.kill();
  }
})().catch(e => { console.error("ERROR", e.message); process.exit(1); });
