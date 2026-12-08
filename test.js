// Cliente de pruebas del keyserver: cifra con AES-256-GCM (misma clave de secrets.json)
// Uso: node test.js [BASE_URL]   (por defecto http://127.0.0.1:8080)
const crypto = require("crypto");
const fs = require("fs");

const BASE = process.argv[2] || "http://127.0.0.1:8080";
const secrets = JSON.parse(fs.readFileSync(__dirname + "/secrets.json", "utf8"));
const AES_KEY = Buffer.from(secrets.aesKey, "hex");
const ADMIN = secrets.adminSecret;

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
  console.log("Base:", BASE);

  // 1. /health
  const h = await fetch(BASE + "/health");
  const hj = await h.json();
  check("health ok:true", hj.ok === true, hj);

  // 2. Crear key (days 30)
  const c = await call("/api/admin/create", { adminSecret: ADMIN, days: 30 });
  const key = c.body.key;
  check("create devuelve key de 10 chars", typeof key === "string" && /^[A-Z2-9]{10}$/.test(key), c.body);
  console.log("  KEY creada:", key);

  // 3. Verify buena con TEST-DEVICE-1 -> activated
  const v1 = await call("/api/verify", { key, deviceId: "TEST-DEVICE-1" });
  check("verify 1er device -> activated", v1.body.ok === true && v1.body.reason === "activated", v1.body);

  // 3b. Verify misma key mismo device -> ok
  const v1b = await call("/api/verify", { key, deviceId: "TEST-DEVICE-1" });
  check("verify mismo device -> ok", v1b.body.ok === true && v1b.body.reason === "ok", v1b.body);

  // 4. Misma key otro device -> device_mismatch
  const v2 = await call("/api/verify", { key, deviceId: "TEST-DEVICE-2" });
  check("verify otro device -> device_mismatch", v2.body.ok === false && v2.body.reason === "device_mismatch", v2.body);

  // 5. Key inventada -> unknown_key
  const v3 = await call("/api/verify", { key: "ZZZZZZZZZZ", deviceId: "TEST-DEVICE-1" });
  check("verify key inventada -> unknown_key", v3.body.ok === false && v3.body.reason === "unknown_key", v3.body);

  // 6. Report frida -> auto-ban; verify con ese device -> device_banned
  const r = await call("/api/report", { deviceId: "TEST-DEVICE-3", reason: "frida", details: "prueba" });
  check("report frida -> received", r.body.received === true, r.body);
  const list = await call("/api/admin/list", { adminSecret: ADMIN });
  check("list muestra TEST-DEVICE-3 banned", list.body.devices && list.body.devices["TEST-DEVICE-3"] && list.body.devices["TEST-DEVICE-3"].banned === true, list.body.devices && list.body.devices["TEST-DEVICE-3"]);
  const c2 = await call("/api/admin/create", { adminSecret: ADMIN, days: 30 });
  const key2 = c2.body.key;
  const v4 = await call("/api/verify", { key: key2, deviceId: "TEST-DEVICE-3" });
  check("verify con device baneado -> device_banned", v4.body.ok === false && v4.body.reason === "device_banned", v4.body);

  // 7. admin/ban + unban
  const b = await call("/api/admin/ban", { adminSecret: ADMIN, deviceId: "TEST-DEVICE-4" });
  check("admin/ban ok", b.body.ok === true, b.body);
  const c3 = await call("/api/admin/create", { adminSecret: ADMIN, days: 30 });
  const v5 = await call("/api/verify", { key: c3.body.key, deviceId: "TEST-DEVICE-4" });
  check("verify device baneado por admin -> device_banned", v5.body.ok === false && v5.body.reason === "device_banned", v5.body);
  const ub = await call("/api/admin/unban", { adminSecret: ADMIN, deviceId: "TEST-DEVICE-4" });
  check("admin/unban ok", ub.body.ok === true, ub.body);
  const v6 = await call("/api/verify", { key: c3.body.key, deviceId: "TEST-DEVICE-4" });
  check("verify tras unban -> activated", v6.body.ok === true && v6.body.reason === "activated", v6.body);

  // 8. set-active false -> inactive
  const sa = await call("/api/admin/set-active", { adminSecret: ADMIN, key: c3.body.key, active: false });
  check("set-active false ok", sa.body.ok === true, sa.body);
  const v7 = await call("/api/verify", { key: c3.body.key, deviceId: "TEST-DEVICE-4" });
  check("verify key desactivada -> inactive", v7.body.ok === false && v7.body.reason === "inactive", v7.body);

  // 9. admin con secret malo -> unauthorized
  const bad = await call("/api/admin/list", { adminSecret: "0000" });
  check("admin secret malo -> unauthorized", bad.body.error === "unauthorized", bad.body);

  // 10. ciphertext malo -> 400 bad_ciphertext en claro
  const badRes = await fetch(BASE + "/api/verify", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ iv: "AAAA", ct: "AAAA", tag: "AAAA" }) });
  const badJson = await badRes.json();
  check("ciphertext malo -> 400 bad_ciphertext", badRes.status === 400 && badJson.error === "bad_ciphertext", { status: badRes.status, ...badJson });

  // 11. delete-key: crear -> borrar -> verify unknown_key + list sin la key
  const c4 = await call("/api/admin/create", { adminSecret: ADMIN, days: 30 });
  const key4 = c4.body.key;
  check("delete-key: key creada", typeof key4 === "string" && key4.length === 10, c4.body);
  const del = await call("/api/admin/delete-key", { adminSecret: ADMIN, key: key4 });
  check("delete-key ok:true", del.body.ok === true, del.body);
  const v8 = await call("/api/verify", { key: key4, deviceId: "TEST-DEVICE-1" });
  check("verify key borrada -> unknown_key", v8.body.ok === false && v8.body.reason === "unknown_key", v8.body);
  const list2 = await call("/api/admin/list", { adminSecret: ADMIN });
  check("list ya no trae la key borrada", list2.body.keys && !(key4 in list2.body.keys), Object.keys(list2.body.keys || {}));
  const del2 = await call("/api/admin/delete-key", { adminSecret: ADMIN, key: key4 });
  check("delete-key key inexistente -> unknown_key", del2.body.error === "unknown_key", del2.body);
  const delBad = await call("/api/admin/delete-key", { adminSecret: "0000", key: key4 });
  check("delete-key secret malo -> unauthorized", delBad.body.error === "unauthorized", delBad.body);

  // 12. Key multi-device (maxDevices 3): 3 devices entran, el 4o -> device_mismatch; delete limpia
  const cm = await call("/api/admin/create", { adminSecret: ADMIN, days: 1, maxDevices: 3 });
  const keyM = cm.body.key;
  check("multi-device: key creada", typeof keyM === "string" && keyM.length === 10, cm.body);
  const vm1 = await call("/api/verify", { key: keyM, deviceId: "TEST-MULTI-1" });
  check("multi-device: 1er device -> activated", vm1.body.ok === true && vm1.body.reason === "activated", vm1.body);
  const vm2 = await call("/api/verify", { key: keyM, deviceId: "TEST-MULTI-2" });
  check("multi-device: 2o device -> ok", vm2.body.ok === true && vm2.body.reason === "ok", vm2.body);
  const vm3 = await call("/api/verify", { key: keyM, deviceId: "TEST-MULTI-3" });
  check("multi-device: 3er device -> ok", vm3.body.ok === true && vm3.body.reason === "ok", vm3.body);
  const vm4 = await call("/api/verify", { key: keyM, deviceId: "TEST-MULTI-4" });
  check("multi-device: 4o device -> device_mismatch", vm4.body.ok === false && vm4.body.reason === "device_mismatch", vm4.body);
  const vm1b = await call("/api/verify", { key: keyM, deviceId: "TEST-MULTI-1" });
  check("multi-device: 1er device sigue -> ok", vm1b.body.ok === true && vm1b.body.reason === "ok", vm1b.body);
  const delM = await call("/api/admin/delete-key", { adminSecret: ADMIN, key: keyM });
  check("multi-device: delete ok", delM.body.ok === true, delM.body);
  const vm5 = await call("/api/verify", { key: keyM, deviceId: "TEST-MULTI-1" });
  check("multi-device: verify tras delete -> unknown_key", vm5.body.ok === false && vm5.body.reason === "unknown_key", vm5.body);

  // 13. Config + verify con datos de bienvenida y kill de actualización
  const sc = await call("/api/admin/set-config", { adminSecret: ADMIN, key: "test_dummy", value: "x1" });
  check("set-config ok", sc.body.ok === true, sc.body);
  const gc = await call("/api/admin/get-config", { adminSecret: ADMIN });
  check("get-config trae test_dummy", gc.body.config && gc.body.config.test_dummy === "x1", gc.body.config);
  const dc = await call("/api/admin/delete-config", { adminSecret: ADMIN, key: "test_dummy" });
  check("delete-config ok", dc.body.ok === true, dc.body);
  const gc2 = await call("/api/admin/get-config", { adminSecret: ADMIN });
  check("get-config ya no trae test_dummy", gc2.body.config && !("test_dummy" in gc2.body.config), gc2.body.config);
  const c5 = await call("/api/admin/create", { adminSecret: ADMIN, days: 1 });
  const key5 = c5.body.key;
  const v9 = await call("/api/verify", { key: key5, deviceId: "TEST-WELCOME-1", deviceName: "Cel de Prueba", appVersion: 1 });
  check("verify trae channelUrl del servidor", typeof v9.body.channelUrl === "string" && v9.body.channelUrl.indexOf("whatsapp.com/channel/") !== -1, v9.body.channelUrl);
  check("verify trae deviceName", v9.body.deviceName === "Cel de Prueba", v9.body.deviceName);
  check("verify trae remainingSec", typeof v9.body.remainingSec === "number" && v9.body.remainingSec > 0, v9.body.remainingSec);
  check("verify appVersion actual -> update no requerido", v9.body.update && v9.body.update.required === false, v9.body.update);
  const v10 = await call("/api/verify", { key: key5, deviceId: "TEST-WELCOME-1", appVersion: 0 });
  check("verify appVersion vieja -> update requerido", v10.body.ok === true && v10.body.update && v10.body.update.required === true, v10.body.update);
  const del5 = await call("/api/admin/delete-key", { adminSecret: ADMIN, key: key5 });
  check("welcome: delete key de prueba ok", del5.body.ok === true, del5.body);

  console.log(`\nResultado: ${pass} PASS, ${fail} FAIL`);
  process.exit(fail ? 1 : 0);
})();
