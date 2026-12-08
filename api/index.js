// Entrada serverless para Vercel: exporta el mismo handler que server.js.
// CommonJS; Vercel invoca module.exports(req, res) como función Node.
module.exports = require("../handler");
