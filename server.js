// Keyserver para Xuper TV / Green Play — verificación de keys con AES-256-GCM.
// Servidor local: usa el handler compartido (handler.js). La misma lógica
// corre en Vercel serverless vía api/index.js. Solo módulos built-in.
// Datos en Supabase (PostgREST); secretos por env vars con fallback a
// secrets.json (0600) solo en local.
const http = require("http");
const handler = require("./handler");

const PORT = parseInt(process.env.PORT || "8080", 10);
const HOST = process.env.HOST || (process.env.PORT ? "0.0.0.0" : "127.0.0.1");

const server = http.createServer(handler);
server.listen(PORT, HOST, () => {
  console.log(`keyserver listening on http://${HOST}:${PORT} (supabase)`);
});
