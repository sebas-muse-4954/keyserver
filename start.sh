#!/bin/bash
# Arranca el keyserver (127.0.0.1:8080) y el túnel público cloudflared.
# Uso: bash ~/workspace/keyserver/start.sh
# Los logs quedan en ~/workspace/keyserver/logs/
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$DIR/logs"

# 1) Servidor Node
if ! curl -s -m 2 http://127.0.0.1:8080/health >/dev/null 2>&1; then
  nohup node "$DIR/server.js" >> "$DIR/logs/server.log" 2>&1 &
  echo "keyserver arrancado (pid $!)"
else
  echo "keyserver ya estaba corriendo"
fi

# 2) Túnel cloudflared (URL pública https://<algo>.trycloudflare.com)
if ! pgrep -f "cloudflared tunnel --url http://127.0.0.1:8080" >/dev/null 2>&1; then
  if command -v cloudflared >/dev/null 2>&1; then
    nohup cloudflared tunnel --url http://127.0.0.1:8080 >> "$DIR/logs/tunnel.log" 2>&1 &
    echo "cloudflared arrancado (pid $!)"
    sleep 5
    grep -oE 'https://[a-zA-Z0-9.-]+\.trycloudflare\.com' "$DIR/logs/tunnel.log" | head -1
  else
    echo "AVISO: cloudflared no instalado; el servidor corre solo en localhost:8080"
  fi
else
  echo "túnel ya estaba corriendo"
  grep -oE 'https://[a-zA-Z0-9.-]+\.trycloudflare\.com' "$DIR/logs/tunnel.log" | head -1
fi
