#!/usr/bin/env bash
# Prepares a new installation: makes the passwords and keys, and writes them everywhere they are needed.
#
#   ./init.sh gate.example.com 192.0.2.10
#
# The first is the name of the admin page, the second this server's address on your LAN. The admin page is only
# published on that address.
#
# It only fills in what is empty, so it is safe to run again and never replaces a value you already have.
set -euo pipefail
cd "$(dirname "$0")"
umask 077

fail() { echo "Not finished: $*" >&2; exit 1; }
trap 'fail "unexpected problem at line $LINENO."' ERR

get() { sed -n "s/^$1=//p" .env | tail -n 1 | tr -d '\r'; }
# Only for values without characters that mean something to sed: the hostname is checked, and the rest is hex.
set_value() {
  if grep -q "^$1=" .env; then sed -i "s/^$1=.*/$1=$2/" .env; else printf '\n%s=%s\n' "$1" "$2" >> .env; fi
}
# 32 random bytes as hex: long enough, and safe in .env, YAML and connection strings. The same as openssl rand -hex 32.
new_secret() { od -An -v -N32 -tx1 /dev/urandom | tr -d ' \n'; }

hostname="${1:-}"
if [ -n "$hostname" ]; then
  [[ "$hostname" =~ ^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$ ]] || fail "'$hostname' is not a hostname. Example: ./init.sh gate.example.com 192.0.2.10"
fi
address="${2:-}"
if [ -n "$address" ]; then
  [[ "$address" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || fail "'$address' is not an IPv4 address. Example: ./init.sh gate.example.com 192.0.2.10"
  [ "$address" != 0.0.0.0 ] || fail "0.0.0.0 would publish the admin page on every network. Use this server's address on your LAN."
fi

if [ ! -f .env ]; then
  [ -n "$hostname" ] || fail "name the address of the admin page, for example: ./init.sh gate.example.com 192.0.2.10"
  [ -n "$address" ] || fail "add this server's address on your LAN, for example: ./init.sh $hostname 192.0.2.10"
  cp .env.example .env
  set_value GATE_HOSTNAME "$hostname"
elif [ -n "$hostname" ] && [ "$(get GATE_HOSTNAME)" != "$hostname" ]; then
  fail ".env already has GATE_HOSTNAME=$(get GATE_HOSTNAME). Change it there if that is wrong."
fi
if [ -z "$(get GATE_ADDRESS)" ]; then
  [ -n "$address" ] || fail "GATE_ADDRESS in .env is empty. Add this server's address on your LAN: ./init.sh $(get GATE_HOSTNAME) 192.0.2.10"
  set_value GATE_ADDRESS "$address"
elif [ -n "$address" ] && [ "$(get GATE_ADDRESS)" != "$address" ]; then
  fail ".env already has GATE_ADDRESS=$(get GATE_ADDRESS). Change it there if that is wrong."
fi

# A database that is already there only accepts its old password, so a new one would lock Gate out.
if [ -z "$(get DB_PASSWORD)" ] && command -v docker > /dev/null; then
  project="${COMPOSE_PROJECT_NAME:-$(sed -n 's/^name: *//p' compose.yaml | tr -d '\r')}"
  volumes="$(docker volume ls -q --filter "label=com.docker.compose.project=$project" 2> /dev/null || true)"
  [ -z "$volumes" ] || fail "DB_PASSWORD is empty, but Docker still has data from an earlier installation. Put its .env back, or use restore.sh."
fi

for name in DB_PASSWORD TRAEFIK_CONFIG_KEY CROWDSEC_BOUNCER_KEY CROWDSEC_PASSWORD GATE_SETUP_CODE; do
  if [ -z "$(get "$name")" ]; then
    set_value "$name" "$(new_secret)"
    echo "Made $name"
  fi
done

# Traefik reads its copies from files of its own.
if [ ! -s secrets/bouncer_key ]; then
  mkdir -p secrets
  printf %s "$(get CROWDSEC_BOUNCER_KEY)" > secrets/bouncer_key
  echo "Wrote secrets/bouncer_key"
fi
[ "$(cat secrets/bouncer_key)" = "$(get CROWDSEC_BOUNCER_KEY)" ] || fail "secrets/bouncer_key and CROWDSEC_BOUNCER_KEY in .env are different. Make them the same."

key="$(get TRAEFIK_CONFIG_KEY)"
[ -f traefik/traefik.yml ] || cp traefik/traefik.example.yml traefik/traefik.yml
if grep -q '<TRAEFIK_CONFIG_KEY from .env>' traefik/traefik.yml; then
  [[ "$key" =~ ^[A-Za-z0-9_-]+$ ]] || fail "TRAEFIK_CONFIG_KEY has special characters. Copy it into traefik/traefik.yml yourself."
  sed -i "s/<TRAEFIK_CONFIG_KEY from .env>/$key/" traefik/traefik.yml
  echo "Wrote the config key to traefik/traefik.yml"
fi
grep -qF -- "$key" traefik/traefik.yml || fail "X-Gate-Key in traefik/traefik.yml and TRAEFIK_CONFIG_KEY in .env are different. Make them the same."
grep -q '^  admin:' traefik/traefik.yml || fail "traefik/traefik.yml has no entry point for the admin page. Copy the lines of \"admin\" from traefik/traefik.example.yml."

port="$(get GATE_PORT)"
echo "Ready. Start with: docker compose up -d"
echo "Then open https://$(get GATE_HOSTNAME):${port:-8444} and enter the setup code, GATE_SETUP_CODE in .env."
