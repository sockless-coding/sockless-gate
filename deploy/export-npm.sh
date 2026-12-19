#!/bin/sh
# Saves the hosts of Nginx Proxy Manager to a file that Gate can import, under Hosts > Import.
# It only reads, through the same API as its admin page, so it doesn't matter which database is behind it.
#
#   sh export-npm.sh [http://address:81] [file]
set -eu
umask 077

url=${1:-http://localhost:81}
url=${url%/}
file=${2:-npm-export.json}

fail() { echo "$*" >&2; exit 1; }
trap 'stty echo 2>/dev/null || true' EXIT
trap 'exit 1' INT TERM

command -v curl >/dev/null || fail "curl is needed."
[ ! -e "$file" ] || fail "$file already exists. Remove it, or give another name."

escape() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }
value() { printf '%s' "$2" | sed -n "s/.*\"$1\" *: *\"\([^\"]*\)\".*/\1/p"; }

# Secrets go through standard input. As arguments, every user of this machine could see them.
post() { curl -sS -H 'Content-Type: application/json' --data-binary @- "$url/api/$1"; }
get() { printf 'header = "Authorization: Bearer %s"\n' "$token" | curl -sS -f -K - "$url/api/nginx/$1"; }

printf 'Email of an administrator of Nginx Proxy Manager: ' >&2
IFS= read -r email
printf 'Password: ' >&2
stty -echo 2>/dev/null || true
IFS= read -r password
stty echo 2>/dev/null || true
echo >&2

answer=$(printf '{"identity":"%s","secret":"%s"}' "$(escape "$email")" "$(escape "$password")" | post tokens) ||
  fail "Nginx Proxy Manager can't be reached at $url."
challenge=$(value challenge_token "$answer")
if [ -n "$challenge" ]; then
  printf 'Two-factor code: ' >&2
  IFS= read -r code
  answer=$(printf '{"challenge_token":"%s","code":"%s"}' "$challenge" "$(escape "$code")" | post tokens/2fa) ||
    fail "Nginx Proxy Manager can't be reached at $url."
fi
token=$(value token "$answer")
[ -n "$token" ] || fail "Sign-in failed. Check the address, email, password and code."

# Everything is fetched before the file is written, so a failure never leaves half a file.
hosts=$(get 'proxy-hosts?expand=access_list') || fail "The proxy hosts could not be read."
# Older versions may include the credentials for DNS providers. Gate doesn't need them.
certificates=$(get certificates | sed 's/\("dns_provider_credentials" *: *\)"\([^"\\]\|\\.\)*"/\1""/g')
[ -n "$certificates" ] || fail "The certificates could not be read."
redirections=$(get redirection-hosts) || fail "The redirection hosts could not be read."
dead=$(get dead-hosts) || fail "The 404 hosts could not be read."
streams=$(get streams) || fail "The streams could not be read."

printf '{"proxy_hosts":%s,"certificates":%s,"redirection_hosts":%s,"dead_hosts":%s,"streams":%s}\n' "$hosts" "$certificates" "$redirections" "$dead" "$streams" > "$file"
echo "Saved to $file. Delete it after the import: it can contain secrets from custom configuration." >&2
