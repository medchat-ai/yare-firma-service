#!/usr/bin/env bash
# Se ejecuta en el servidor (vía ssh, script por stdin). Recibe la API key en la variable FIRMA_API_KEY.
# Uso: bash -s -- <raiz-del-entorno> <rama>
set -euo pipefail

root="$1"
branch="$2"
key="${FIRMA_API_KEY:-}"

if [[ ${#key} -lt 32 || ! "$key" =~ ^[A-Za-z0-9+/=_-]+$ ]]; then
  echo "ERROR: FIRMA_API_KEY ausente, menor de 32 caracteres o con caracteres no permitidos." >&2
  exit 1
fi

backend="$root/yare-backend"
firma="$root/yare-firma-service"
[[ -f "$backend/.env" ]] || { echo "ERROR: no existe $backend/.env" >&2; exit 1; }

# Reemplaza solo FIRMA_API_KEY y conserva el resto del .env (y sus permisos).
umask 077
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
grep -v '^FIRMA_API_KEY=' "$backend/.env" > "$tmp" || true
printf 'FIRMA_API_KEY=%s\n' "$key" >> "$tmp"
cat "$tmp" > "$backend/.env"

if [[ -n "$(git -C "$firma" status --porcelain)" ]]; then
  echo "ERROR: el checkout de firma tiene cambios locales; se cancela para protegerlos." >&2
  exit 1
fi
git -C "$firma" fetch origin "$branch"
git -C "$firma" merge --ff-only "origin/$branch"

# clinical-api también lee FIRMA_API_KEY; se recrea para tomar el valor vigente.
cd "$backend"
docker compose up -d --build firma-service clinical-api
docker compose ps firma-service clinical-api
