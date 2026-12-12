// count-v3.js — ¿Cuántas personas tienen la V3 instalada?
// Llama POST /api/admin/v3-count en producción (sobre cifrado) y muestra
// el total de instalaciones únicas, activos en 7 días y la lista.
// Uso: node count-v3.js [baseUrl]   (default https://keyserver-red.vercel.app)
const crypto = require("crypto");
const fs = require("fs");

const secrets = JSON.parse(fs.readFileSync(__dirname + "/secrets.json", "utf8"));
const AES_KEY = Buffer.from(secrets.aesKey, "hex");
const BASE = process.argv[2] || "https://keyserver-red.vercel.app";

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

(async () => {
  const res = await fetch(BASE + "/api/admin/v3-count", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: enc({ adminSecret: secrets.adminSecret }),
  });
  const data = dec(await res.text());
  if (!data.ok) {
    console.log("ERROR:", JSON.stringify(data));
    process.exit(1);
  }
  console.log(`Instalaciones V3 únicas: ${data.installs} (activos últimos 7 días: ${data.active7d})`);
  for (const d of data.devices) {
    const f = d.first ? new Date(d.first * 1000).toISOString() : "-";
    const l = d.last ? new Date(d.last * 1000).toISOString() : "-";
    console.log(`  ${d.deviceId}  v${d.version ?? "?"}  ${d.name || "(sin nombre)"}  primera: ${f}  última: ${l}`);
  }
})().catch((e) => { console.error("ERROR", e.message); process.exit(1); });
