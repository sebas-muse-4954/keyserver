# Keyserver — verificación de keys Xuper TV / Green Play

Servidor Node.js **sin dependencias** (solo `http` + `crypto` built-in).
Escucha en `127.0.0.1:8080` en local (en Render, `0.0.0.0:$PORT`).
Los datos viven en **Supabase** (PostgREST): tablas `keys`, `devices`, `reports`
con RLS activado; el servidor usa la `service_role` key, que elude RLS.
`data.json` es legado y ya no se lee (queda en disco como respaldo).

## Secretos / variables de entorno

`SUPABASE_URL`, `SUPABASE_SERVICE_KEY`, `AES_KEY` (hex), `ADMIN_SECRET`.
En local caen a `secrets.json` (0600) si la variable no existe; en Render van
en el dashboard (ver `render.yaml`, `sync: false`). **Nunca** commitear
`secrets.json` ni ningún secreto al repo.

OJO: las tablas creadas por SQL Editor NO heredan permisos. Hay que correr
en el SQL Editor de Supabase (ver `supabase/schema.sql`):
`GRANT ALL ON public.keys/devices/reports TO service_role;`
Sin eso PostgREST devuelve `42501 permission denied` aunque la key sea válida.

## Archivos

| Archivo | Qué es |
|---|---|
| `server.js` | El servidor (endpoints `/health`, `/api/verify`, `/api/report`, `/api/admin/*`) |
| `secrets.json` | **SECRETO, permisos 0600, NO compartir**: clave AES-256 + admin secret + Supabase |
| `data.json` | Legado (ya no se lee; el almacén es Supabase) |
| `test.js` | Suite de pruebas (usa la clave de `secrets.json`): `node test.js [BASE_URL]` |
| `seed.js` | Siembra la key de prueba FPQ4ALEA6B vía la API: `node seed.js [BASE_URL]` |
| `supabase/schema.sql` | Tablas + RLS + GRANTs para service_role |
| `supabase/README.md` | Pasos de Supabase |
| `package.json` | `npm start` → `node server.js` |
| `render.yaml` | Para moverlo a Render luego (web service, plan free) |
| `start.sh` | Arranque manual (servidor + túnel) |
| `logs/` | `server.log`, `tunnel.log` |

## Cifrado (obligatorio para C++ y generador)

Todos los endpoints menos `GET /health` usan cuerpo JSON cifrado **AES-256-GCM**
con la clave pre-compartida de `secrets.json` (`aesKey`, hex):

- Request HTTP: `{"iv":"<base64 12 bytes>","ct":"<base64>","tag":"<base64 16 bytes>"}`
- Plaintext: el JSON string del payload. AAD vacío.
- La respuesta usa el mismo formato de sobre.
- Descifrado fallido o JSON inválido → HTTP 400 `{"error":"bad_ciphertext"}` **en claro**.

## Endpoints

- `GET /health` → `{"ok":true}` (en claro).
- `POST /api/verify` `{key, deviceId}` → `{ok, expires, reason}`.
  Razones: `activated` (primera vez, amarra el deviceId), `ok`, `unknown_key`,
  `inactive`, `banned`, `expired`, `device_banned`, `device_mismatch`.
- `POST /api/report` `{deviceId, reason, details}` → `{received:true}`.
  Auto-banea el dispositivo si `reason` es `tamper`, `root`, `frida`,
  `emulator` o `termux`.
- `POST /api/admin/create` `{adminSecret, days?}` → `{key}` (key de 10 caracteres,
  A-Z + 2-9 sin 0/O/1/I; `days` por defecto 30). `adminSecret` va DENTRO del
  payload cifrado.
- `POST /api/admin/list` `{adminSecret}` → `{keys, devices, reports}`.
- `POST /api/admin/ban` / `unban` `{adminSecret, deviceId}` → `{ok:true}`.
- `POST /api/admin/set-active` `{adminSecret, key, active}` → `{ok:true}`.
- `adminSecret` incorrecto → `{error:"unauthorized"}` (cifrado).

## Arranque persistente (esta VM)

Hay unidades **systemd del sistema** (no `--user`, que no funciona aquí; tampoco
hay `cron`):

- `keyserver.service` — el servidor Node, `Restart=always`. **Activa.**
- `keyserver-tunnel.service` — `cloudflared tunnel --url http://127.0.0.1:8080`,
  `Restart=on-failure` cada 300 s. **Actualmente FALLA** (ver "Túnel" abajo) y
  reintenta solo cada 5 minutos.

```bash
sudo systemctl status keyserver.service keyserver-tunnel.service
sudo systemctl restart keyserver.service
tail -f ~/workspace/keyserver/logs/server.log
```

Arranque manual (si systemd no está): `bash ~/workspace/keyserver/start.sh`
(levanta servidor + túnel con nohup; los logs quedan en `logs/`).

## Túnel público — ⚠️ BLOQUEADO en esta VM

**No hay URL pública todavía.** cloudflared **sí está instalado**
(`/usr/local/bin/cloudflared`, v2026.12.0, descargado de GitHub releases al
primer intento), pero el túnel quick no se puede crear desde esta VM:

```
failed to request quick Tunnel: Post "https://api.trycloudflare.com/tunnel":
tls: first record does not look like a TLS handshake
```

Causa verificada: la VM **no tiene salida directa a internet**
(`curl --noproxy https://example.com` → 000); todo el tráfico sale por el
proxy HTTP del entorno (`hatch-egress-proxy:3128`, variables `HTTPS_PROXY`).
`curl` y `node fetch` por ese proxy funcionan (TLS OK), pero la llamada a la
API de trycloudflare que hace cloudflared **no pasa por el proxy**: intenta
TCP directo, que el sandbox intercepta, y recibe bytes HTTP planos donde
esperaba TLS. Se probó 3 veces (con y sin `ALL_PROXY`). Como alternativa se
probó `localtunnel` (npx): también se cuelga en silencio (misma causa: TLS
directo bloqueado). Además el plano de datos del túnel usa QUIC/UDP, que
tampoco pasaría por este proxy.

**Qué hacer para tener URL pública (elige una):**
1. Correr `cloudflared tunnel --url http://127.0.0.1:8080` desde una máquina con
   internet directo (o desde la nube de Chispita si ahí sí hay salida directa).
   El servidor en esta VM seguiría sirviendo, pero el túnel tiene que correr
   donde sí haya salida.
2. **Recomendado: desplegar en Render** con el `render.yaml` incluido
   (web service, plan free, `npm start`). Render da URL pública fija
   (`https://<servicio>.onrender.com`) y no depende de esta VM ni de túneles.
   OJO: en Render hay que subir `secrets.json` como variables de entorno o
   archivo secreto — **nunca** commitear `secrets.json` a un repo público.
   (El plan free de Render se duerme sin tráfico; la app usa permiso cacheado.)

## Si la VM se reemplaza

Los archivos en `~/workspace` sobreviven, los procesos no. Hay que:
1. `bash ~/workspace/keyserver/start.sh` (o reinstalar las unidades systemd
   desde este README si se quiere persistencia).
2. Reinstalar cloudflared si no está: el binario quedó en
   `~/workspace/keyserver/cloudflared` (copiar a `/usr/local/bin/`).
3. Verificar: `node ~/workspace/keyserver/test.js http://127.0.0.1:8080`.

## Pruebas

`node test.js [BASE_URL]` — por defecto `http://127.0.0.1:8080`.
Cubre: health, crear key, verify activated/ok/mismatch/unknown_key,
report frida → auto-ban → device_banned, ban/unban, set-active → inactive,
admin no autorizado, ciphertext malo → 400, delete-key.
Última corrida local: **17/17 PASS** (2026-12-07, contra data.json).
Pendiente: correrla contra la URL pública cuando exista el túnel o Render.
Para probar en local sin chocar con el servicio de 8080:
`PORT=8081 node server.js` y luego `node test.js http://127.0.0.1:8081`.
Siembra de la key de prueba: `node seed.js http://127.0.0.1:8081`.
