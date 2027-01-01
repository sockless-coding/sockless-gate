# Where the project stands

Last updated: 2027-01-01. Read this first when picking the work up again, and update it at the end of a session.

## Done

Both milestones in [DESIGN.md](DESIGN.md) are built and on `main`:

- Hosts, path routes, geo and LAN-only policies, served to Traefik as a complete, checked config
- Address ranges on a geo policy, for an office or VPN that gets in whatever its country
- Certificates: ACME through Traefik, and uploaded PFX or PEM files
- The certificate of the admin page itself: uploaded, from an issuer, or none, chosen under Settings. Before, an uploaded one was only handed to Traefik when a host used it
- Firewall level per host (Standard, Strict, Strict for Nextcloud), exceptions for single rules, and what to do while CrowdSec is down
- Overview, statistics per host, blocked requests with the rule behind them, and bans that can be lifted
- Most visited pages and where visitors came from, on the overview and per host. An existing installation needs two more lines in `traefik.yml` for it (see Update in the README)
- Browsers and operating systems of page views, without versions, on the overview and per host. An existing installation needs one more line in `traefik.yml` for it (see Update in the README)
- Users with three roles, two-factor sign-in, optional sign-in through an OpenID Connect provider or with Active Directory, audit log
- Hosts that redirect to another address, also imported from Nginx Proxy Manager
- Trying Strict: a host on Standard can report what Strict would refuse, per path and rule, without stopping or banning anyone. An existing installation needs the new files in `deploy/` first (see Update in the README)
- Limits per visitor, for a host or one path such as a sign-in page
- A maintenance page for visitors from outside, while the LAN still reaches the site. It comes from a new container, `pages`
- Sign-in before a site, through a service such as Authelia or Authentik
- Looking up an address: its bans, what was refused lately and why, and which sites let it in now
- Temporary changes that end by themselves: another access policy or maintenance for a host, and an address that gets in through a geo policy
- Undoing a change to a host, access policy, sign-in service or firewall rule from the audit log
- Alerts by webhook or email, and a page that shows what is wrong now
- An alert when a backend doesn't answer. Traefik checks the connection, apart from the site itself
- An optional summary of the week by webhook or email, every Monday
- Backup and restore scripts, and an alert when backups stop
- `deploy/init.sh`: makes the passwords and keys of a new installation and writes them to the three files that need them. Tested with Git Bash on Windows and in a Debian container, not yet on a real server
- Import of hosts from Nginx Proxy Manager, through `deploy/export-npm.sh` and a page under Hosts
- `run.bat`: the complete stack on one PC, for testing by hand (see [dev/README.md](../dev/README.md)). Gate's own pages use .NET's development certificate there, because browsers don't cache styles and fonts behind a certificate warning
- Styles, fonts, icons and scripts are loaded once instead of on every page. While signed in, they were marked `no-store`, which made the icons blink. Checked with Edge
- Moving between pages with htmx, which replaces only the content. Checked with Edge, by hand-run scripts and not in the test suite
- `run sample`: 30 days of made-up statistics in the dev environment, for hosts that can be imported from `dev/sample-hosts.json`
- The admin page on its own port (8444), published only on the server's LAN address. Port 443 no longer leads to it. An existing installation needs changes for it (see Update in the README)
- Managing Traefik and CrowdSec from the UI: certificate issuers and DNS logins, bans by hand, firewall rules of your own, restarting and reloading, and updating the containers through Sockless Port (its API is on the branch `feature/stack-api` there)
- A read-only list of hosts for other programs, such as Sockless Nexus, with tokens made under Users > Programs (`/api/v1/hosts`)
- Releases through a GitHub workflow, numbered year.month.revision, with the image on ghcr.io
- Checks of the whole stack, run separately (see [their README](../tests/Sockless.Gate.StackTests/README.md))
- Pages that fit on a phone, Gate as an app, and sign-in with a passkey. Measured and tried in Edge at the size of a phone, with a made-up fingerprint reader
- Traefik raised from 3.7.23 to 3.8.3, because 3.7 only gets critical and security fixes since 3.8 came out. All checks of the whole stack pass with it

## Not proven yet

Everything has only run on a Windows PC with Docker Desktop and in the release workflow on Linux, with test sites and a test certificate authority. Still to try with a real installation:

1. Let's Encrypt through Loopia (`le`), and the HTTP challenge for domains at Network Solutions (`le-http`). The other DNS providers were only checked up to the point where Traefik contacts them
2. Whether visitors' real addresses reach Traefik. If the overview shows "Local network" for a visit from outside, geo rules and bans don't work
3. The real apps behind the firewall, especially Nextcloud on Strict for Nextcloud. Trying Strict first shows the false alarms
4. `backup.sh` and `restore.sh` on Linux, and restoring a backup into a newer version of Gate
5. An authenticator app on a real phone
6. The import with the real Nginx Proxy Manager. It was tested with a fresh 2.17.1 on SQLite and made-up hosts, not with MySQL or an older version
7. OpenID Connect with another provider than Keycloak. Entra ID, Authentik and Authelia should work, but were not tried
8. Sign-in with a Windows domain. It was tested with Samba, which should behave the same
9. Updating the containers through Sockless Port. Both sides were tested, Port's API with a real Docker engine, but not yet with each other
10. Sign-in before a site with Authelia or Authentik themselves. It was tested with a stand-in that agrees or refuses
11. Alerts to the real Slack, Discord and ntfy, and through a mail server with TLS and a login. Each was tested against a stand-in, and email only without encryption
12. The app and a passkey on a real phone, Android and iPhone

The plan is in [TRIAL.md](TRIAL.md): a spare hostname next to Nginx Proxy Manager first, then all of the roughly 11 hosts prepared, then one switch that can be undone.

## Next

The trial in [TRIAL.md](TRIAL.md). Nothing else is planned until then, because it decides what comes next.

Open questions are at the end of [DESIGN.md](DESIGN.md).

## Things that are easy to get wrong

- Check changes to `deploy/` against the running stack, not only with `dotnet test`: run `dotnet test --project tests/Sockless.Gate.StackTests`. To look at something by hand, use `run.bat`.
- "Known traps" in [DESIGN.md](DESIGN.md) lists what Traefik, CrowdSec and their plugins do unexpectedly. Add to it.
- `dev/run.ps1` and `tests/Sockless.Gate.StackTests/Stack.cs` make their settings from the files in `deploy/` and stop with a message when a text they replace has changed there.
