# Where the project stands

Last updated: 2026-12-19. Read this first when picking the work up again, and update it at the end of a session.

## Done

Both milestones in [DESIGN.md](DESIGN.md) are built and on `main`:

- Hosts, path routes, geo and LAN-only policies, served to Traefik as a complete, checked config
- Certificates: ACME through Traefik, and uploaded PFX or PEM files
- Firewall level per host (Standard, Strict, Strict for Nextcloud), exceptions for single rules, and what to do while CrowdSec is down
- Overview, statistics per host, blocked requests with the rule behind them, and bans that can be lifted
- Users with three roles, two-factor sign-in, optional sign-in through an OpenID Connect provider, audit log
- Backup and restore scripts
- Import of hosts from Nginx Proxy Manager, through `deploy/export-npm.sh` and a page under Hosts
- `run.bat`: the complete stack on one PC, for testing by hand (see [dev/README.md](../dev/README.md))

## Not proven yet

Everything has only run on a Windows PC with Docker Desktop, test sites and a test certificate authority. Still to try with a real installation:

1. Let's Encrypt through Loopia (`le`), and the HTTP challenge for domains at Network Solutions (`le-http`)
2. Whether visitors' real addresses reach Traefik. If the overview shows "Local network" for a visit from outside, geo rules and bans don't work
3. The real apps behind the firewall, especially Nextcloud on Strict for Nextcloud
4. `backup.sh` and `restore.sh` on Linux, and restoring a backup into a newer version of Gate
5. An authenticator app on a real phone
6. The import with the real Nginx Proxy Manager. It was tested with a fresh 2.17.1 on SQLite and made-up hosts, not with MySQL or an older version
7. OpenID Connect with another provider than Keycloak. Entra ID, Authentik and Authelia should work, but were not tried

The plan is one unimportant host next to Nginx Proxy Manager first, then Nextcloud, then the rest of the roughly 11 hosts.

## Next

In this order, unless the trial brings up something more urgent:

1. **Keep the checks of the whole stack in the repository.** So far they were throwaway scripts. They found bugs that the tests in `tests/` can't, such as Traefik not watching subdirectories and the sign-out button never having worked.
2. **Sign-in through Active Directory directly (LDAP).** Nice to have, and only if OpenID Connect doesn't cover it.

Open questions are at the end of [DESIGN.md](DESIGN.md).

## Things that are easy to get wrong

- Check changes to `deploy/` against the running stack, not only with `dotnet test`. `run.bat` is the quickest way.
- "Known traps" in [DESIGN.md](DESIGN.md) lists what Traefik, CrowdSec and their plugins do unexpectedly. Add to it.
- `dev/run.ps1` makes its settings from the files in `deploy/` and stops with a message when a text it replaces has changed there.
