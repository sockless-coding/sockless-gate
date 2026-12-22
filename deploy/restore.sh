#!/usr/bin/env bash
# Puts back a backup made by backup.sh, on this server or a new one.
#
#   ./restore.sh backups/sockless-gate-20261218-030000.tar.gz
#
# It replaces the hosts, certificates, users, statistics, passwords and keys of this installation. What is there now is
# saved first. Sites are down for about a minute.
set -euo pipefail
cd "$(dirname "$0")"
umask 077

fail() { echo "Restore failed: $*" >&2; exit 1; }
trap 'fail "unexpected problem at line $LINENO."' ERR

assume_yes=
if [ "${1:-}" = --yes ]; then assume_yes=1; shift; fi
file="${1:-}"
[ -n "$file" ] || fail "name the backup file, for example: ./restore.sh backups/sockless-gate-20261218-030000.tar.gz"
[ -f "$file" ] || fail "$file does not exist."

mkdir -p backups
work="$(mktemp -d backups/.restore.XXXXXX)"
trap 'rm -rf "$work"' EXIT
tar -C "$work" -xzf "$file" || fail "$file can't be read."
grep -qx 'format=1' "$work/about.txt" 2>/dev/null || fail "$file is not a Sockless Gate backup, or comes from a newer version."
(cd "$work" && sha256sum --quiet -c checksums.txt) || fail "$file is damaged."
[ -f "$work/config/.env" ] || fail "$file contains no .env."

about() { sed -n "s/^$1=//p" "$work/about.txt"; }
echo "Backup of $(about created): hosts $(about hosts), uploaded certificates $(about certificates)."

setting() { if [ -f "$2" ]; then sed -n "s/^$1=//p" "$2" | tail -1 | tr -d '\r'; fi; }
# The admin page is published on an address of this server, which can be another one than in the backup.
address="${GATE_ADDRESS:-$(setting GATE_ADDRESS .env)}"
address="${address:-$(setting GATE_ADDRESS "$work/config/.env")}"
[ -n "$address" ] || fail "the backup doesn't say where to publish the admin page. Add this server's LAN address: GATE_ADDRESS=192.0.2.10 ./restore.sh $file"
[[ "$address" =~ ^[0-9.]+$ ]] || fail "GATE_ADDRESS '$address' is not an IPv4 address."
if command -v ip > /dev/null && ! grep -qF " $address/" <<< "$(ip -o addr)"; then
  fail "this server doesn't have the address $address. Give its own LAN address: GATE_ADDRESS=192.0.2.10 ./restore.sh $file"
fi

if [ -z "$assume_yes" ]; then
  echo "This replaces everything in this installation, including users and passwords. Sites are down for about a minute."
  read -r -p "Type restore to continue: " answer
  [ "$answer" = restore ] || fail "cancelled, nothing was changed."
fi

# ---- Save what is here now ----
if [ -f .env ] && docker compose exec -T db pg_isready -q -U gate -d gate 2>/dev/null; then
  echo "Saving the current state first."
  PREFIX=before-restore ./backup.sh || fail "the current state could not be saved, so nothing was changed."
elif [ -f .env ] && [ -n "$(docker compose ps -aq db 2>/dev/null)" ]; then
  fail "there is an installation here, but its database isn't running, so it can't be saved first. Start it with 'docker compose up -d db', or remove it."
fi

# ---- Settings and secrets ----
old_bouncer_key="$(setting CROWDSEC_BOUNCER_KEY .env)"
new_bouncer_key="$(setting CROWDSEC_BOUNCER_KEY "$work/config/.env")"

cp "$work/config/.env" .env
if grep -q '^GATE_ADDRESS=' .env; then sed -i "s/^GATE_ADDRESS=.*/GATE_ADDRESS=$address/" .env; else printf '\nGATE_ADDRESS=%s\n' "$address" >> .env; fi
if [ -d "$work/config/secrets" ]; then mkdir -p secrets; cp -R "$work/config/secrets/." secrets/; fi
if [ -f "$work/config/traefik/traefik.yml" ]; then cp "$work/config/traefik/traefik.yml" traefik/traefik.yml; fi

# The other files belong to the version you run now, so an older copy must not replace them.
different=()
while IFS= read -r path; do
  case "$path" in ./.env | ./secrets/* | ./traefik/traefik.yml) continue ;; esac
  cmp -s "$work/config/$path" "$path" || different+=("${path#./}")
done < <(cd "$work/config" && find . -type f)

# ---- Data ----
docker compose stop gate traefik > /dev/null 2>&1 || true
docker compose --progress quiet up -d db
for _ in $(seq 60); do
  # Over the network: while a new database is being set up it only answers locally.
  if docker compose exec -T db pg_isready -q -h 127.0.0.1 -U gate -d gate; then ready=1; break; fi
  sleep 1
done
[ -n "${ready:-}" ] || fail "the database did not start. See: docker compose logs db"

sql() { docker compose exec -T db env PGOPTIONS=--client-min-messages=warning psql -q -v ON_ERROR_STOP=1 -U gate -d postgres -c "$1"; }
sql 'DROP DATABASE IF EXISTS gate_restored WITH (FORCE)'
sql 'CREATE DATABASE gate_restored'
docker compose exec -T db pg_restore -U gate -d gate_restored --no-owner --exit-on-error --single-transaction < "$work/database.dump" \
  || fail "the database could not be loaded. The old one is still in place; start it with: docker compose up -d"

# Only now does anything old disappear.
sql 'DROP DATABASE IF EXISTS gate WITH (FORCE)'
sql 'ALTER DATABASE gate_restored RENAME TO gate'
# An existing database volume still has the password from before.
docker compose exec -T db sh -c "psql -q -v ON_ERROR_STOP=1 -U gate -d gate -v pw=\"\$POSTGRES_PASSWORD\"" <<< "ALTER USER gate PASSWORD :'pw'" > /dev/null

# The database only knows of backups before this one. What it holds now is in the file, so there is a backup of it.
docker compose exec -T db psql -q -v ON_ERROR_STOP=1 -v bytes="$(wc -c < "$file" | tr -d ' ')" -U gate -d gate > /dev/null <<'SQL'
SELECT to_regclass('"LastBackup"') IS NOT NULL AS known \gset
\if :known
  INSERT INTO "LastBackup" ("Id", "At", "Bytes") VALUES (1, now(), :bytes) ON CONFLICT ("Id") DO UPDATE SET "At" = excluded."At", "Bytes" = excluded."Bytes";
\endif
SQL

replace() { # service, directory, archive
  docker compose --progress quiet run --rm --no-deps -T --entrypoint sh "$1" -c "find $2 -mindepth 1 -delete && tar -C $2 -xf -" < "$work/$3"
}
docker compose --progress quiet run --rm --no-deps -T prepare # Traefik can't start on a new server without this
replace gate /keys gate-keys.tar
replace traefik /acme acme.tar

# ---- Start ----
docker compose --progress quiet up -d
if [ -n "$old_bouncer_key" ] && [ "$old_bouncer_key" != "$new_bouncer_key" ]; then
  # CrowdSec keeps the key it first saw, and would refuse every request from Traefik.
  for _ in $(seq 60); do
    if docker compose exec -T crowdsec cscli bouncers delete traefik > /dev/null 2>&1; then break; fi
    sleep 1
  done
  docker compose --progress quiet restart crowdsec
fi

started=
for _ in $(seq 90); do
  if docker compose exec -T traefik wget -q -O /dev/null http://gate:8080/sign-in 2> /dev/null; then started=1; break; fi
  sleep 1
done
[ -n "$started" ] || fail "everything was put back, but Sockless Gate doesn't answer. See: docker compose logs gate"

echo "Restored. Sign in with the users and passwords from the backup."
if ! grep -q '^  admin:' traefik/traefik.yml; then
  echo
  echo "The admin page can't be reached yet, because traefik/traefik.yml comes from an older version. Copy the lines of"
  echo "\"admin\" from traefik/traefik.example.yml, then run: docker compose restart traefik"
fi
if [ "${#different[@]}" -gt 0 ]; then
  kept="backups/config-from-$(basename "$file" .tar.gz)"
  rm -rf "$kept"
  cp -R "$work/config" "$kept"
  rm -rf "$kept/.env" "$kept/secrets" "$kept/traefik/traefik.yml"
  echo
  echo "These files differ from the backup and were left as they are. If you had changed them yourself, compare them with"
  echo "the copies in $kept:"
  printf '  %s\n' "${different[@]}"
fi
