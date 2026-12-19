#!/bin/sh
# Starts a Samba domain controller for the checks: corp.example.com, with a few users and groups.
set -eu
export PASSWORD="$1"

mkdir -p /tls /var/lib/samba/private
cp /domain/server.key /domain/server.crt /domain/ca.crt /tls/
chmod 600 /tls/server.key # Samba refuses a key that others can read

if [ ! -f /etc/samba/smb.conf ]; then
  samba-tool domain provision --realm=CORP.EXAMPLE.COM --domain=CORP --host-name=dc1 --server-role=dc --dns-backend=SAMBA_INTERNAL \
    --adminpass="Only-for-checks-1" --option="posix:eadb = /var/lib/samba/private/eadb.tdb" \
    --option="tls keyfile = /tls/server.key" --option="tls certfile = /tls/server.crt" --option="tls cafile = /tls/ca.crt"

  samba-tool domain passwordsettings set --complexity=off --account-lockout-threshold=0
  for user in adam olga nora dora; do samba-tool user create "$user" "$PASSWORD"; done
  samba-tool user disable dora
  # adam is in the group only through another one, as is usual.
  for group in gate-admins gate-operators it-team; do samba-tool group add "$group"; done
  samba-tool group addmembers it-team adam
  samba-tool group addmembers gate-admins it-team,dora
  samba-tool group addmembers gate-operators olga
fi

exec samba --foreground --no-process-group --debug-stdout
