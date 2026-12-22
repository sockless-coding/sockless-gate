#!/usr/bin/env bash
# Saves everything needed to rebuild this installation in one file. Sites and the admin page stay online.
#
#   ./backup.sh            writes to ./backups and keeps the newest 14 files
#   BACKUP_DIR=/mnt/nas KEEP=30 ./backup.sh
#
# The file contains passwords and private keys. Keep it where only you can read it.
set -euo pipefail
cd "$(dirname "$0")"
umask 077

BACKUP_DIR="${BACKUP_DIR:-backups}"
KEEP="${KEEP:-14}"
PREFIX="${PREFIX:-sockless-gate}"

fail() { echo "Backup failed: $*" >&2; exit 1; }
trap 'fail "line $LINENO. No backup was written."' ERR

[ -f .env ] || fail "there is no .env here. Run this in the deploy folder of a running installation."
docker compose exec -T db pg_isready -q -U gate -d gate || fail "the database isn't running. Start it with: docker compose up -d"

mkdir -p "$BACKUP_DIR"
work="$(mktemp -d "$BACKUP_DIR/.unfinished.XXXXXX")"
trap 'rm -rf "$work"' EXIT
mkdir "$work/config"

docker compose exec -T db pg_dump -U gate -d gate --format=custom > "$work/database.dump"

# Through the services themselves: they know the volumes, and have the right user to read them.
docker compose --progress quiet run --rm --no-deps -T --entrypoint tar gate -C /keys -cf - . > "$work/gate-keys.tar"
docker compose --progress quiet run --rm --no-deps -T --entrypoint tar traefik -C /acme -cf - . > "$work/acme.tar"

for path in .env compose.yaml compose.oidc.yaml compose.ad.yaml compose.port.yaml compose.alerts.yaml secrets traefik crowdsec pages; do
  if [ -e "$path" ]; then cp -R "$path" "$work/config/"; fi
done

# Read everything back before calling it a backup.
tables="$(docker compose exec -T db pg_restore --list < "$work/database.dump" | grep -c ' TABLE DATA ')"
[ "$tables" -ge 5 ] || fail "the database dump is incomplete."
grep -q '\.xml$' <<< "$(tar -tf "$work/gate-keys.tar")" || fail "no encryption keys were found. Has Sockless Gate been started?"
tar -tf "$work/acme.tar" > /dev/null

cat > "$work/about.txt" <<EOF
format=1
created=$(date -u +%Y-%m-%dT%H:%M:%SZ)
migration=$(docker compose exec -T db psql -U gate -d gate -tAc 'SELECT "MigrationId" FROM "__EFMigrationsHistory" ORDER BY 1 DESC LIMIT 1' | tr -d '\r')
hosts=$(docker compose exec -T db psql -U gate -d gate -tAc 'SELECT COUNT(*) FROM "Hosts"' | tr -d '\r')
certificates=$(docker compose exec -T db psql -U gate -d gate -tAc 'SELECT COUNT(*) FROM "Certificates"' | tr -d '\r')
EOF
(cd "$work" && sha256sum database.dump gate-keys.tar acme.tar > checksums.txt)

file="$BACKUP_DIR/$PREFIX-$(date -u +%Y%m%d-%H%M%S).tar.gz"
tar -C "$work" -czf "$work.tar.gz" about.txt checksums.txt database.dump gate-keys.tar acme.tar config
mv "$work.tar.gz" "$file"
echo "Saved $file ($(du -h "$file" | cut -f1), $(sed -n 's/^hosts=//p' "$work/about.txt") hosts)"

# Sockless Gate can't see the file, so it is told. It warns when this stops happening. An older version has no such table.
docker compose exec -T db psql -q -v ON_ERROR_STOP=1 -v bytes="$(wc -c < "$file" | tr -d ' ')" -U gate -d gate > /dev/null <<'SQL' || echo "The backup is fine, but Sockless Gate could not be told about it, so it may warn about missing backups." >&2
SELECT to_regclass('"LastBackup"') IS NOT NULL AS known \gset
\if :known
  INSERT INTO "LastBackup" ("Id", "At", "Bytes") VALUES (1, now(), :bytes) ON CONFLICT ("Id") DO UPDATE SET "At" = excluded."At", "Bytes" = excluded."Bytes";
\endif
SQL

# Only files this script made, and never the one just written.
find "$BACKUP_DIR" -maxdepth 1 -type f -name "$PREFIX-[0-9]*-[0-9]*.tar.gz" | sort -r | tail -n "+$((KEEP + 1))" | while IFS= read -r old; do
  rm -f -- "$old"
  echo "Removed old backup $old"
done
