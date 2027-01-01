# Sockless Gate

A self-hosted control plane for [Traefik](https://traefik.io/) and [CrowdSec](https://www.crowdsec.net/). Add a site, choose who can reach it and which protection it gets, and pick its certificate, all from a LAN-only web page.

- **Hosts and routes:** hostnames, aliases and path routes, each with its own backend. A host can also redirect to another address.
- **Protection per host:** web application firewall, geo rules, LAN-only access, sign-in before the site, limits per visitor, security headers.
- **Temporary changes:** open a site for two hours, or let one address in until next week. It ends by itself.
- **Certificates:** automatic ones through ACME (Let's Encrypt or a company CA), or uploaded PFX and PEM files.
- **Overview:** traffic, blocked requests by reason and country, errors and response times, for all sites or one.
- **Alerts** by webhook or email, for example when a certificate isn't renewed or CrowdSec is down.
- **Bans:** who CrowdSec keeps out and why. Ban an address yourself, or lift a ban.
- **Your own firewall rules**, on top of the built-in ones.
- **Roles and audit log:** Viewer, Operator and Admin, and a record of every change. Admins can undo one.

Sockless Gate is never in the request path. Traefik polls it for configuration and keeps serving if it is down.

## Install

You need Docker with Compose, and a DNS name for the admin page that resolves to this server on your LAN. The server needs a fixed address there.

1. In `deploy/`, run this with the DNS name of your admin page and the server's LAN address:

   ```
   ./init.sh gate.example.com 192.0.2.10
   ```

   It makes `.env`, `secrets/bouncer_key` and `traefik/traefik.yml`, with a random value for every password and key. It never replaces a value that is already there. You don't need a CrowdSec account.
2. Look through `.env` for the optional settings.
3. Check that `lan-only` in `traefik/dynamic/middlewares.yml` matches your networks.
4. Start it:

   ```
   docker compose up -d
   ```

   This downloads the newest release. To run your own build of the code, add `--build`.

5. Open `https://<GATE_HOSTNAME>:8444`, enter the setup code from `.env` and create the first administrator. Your browser warns about the certificate, because there is none yet.
6. Choose **Certificates**, then **Certificate issuers**, and complete the two that are listed. See [Certificate issuers](#certificate-issuers). To use a certificate of your own for the admin page instead, see [Certificate of the admin page](#certificate-of-the-admin-page).

The admin page has its own port, 8444, which is only open on the LAN address you gave. **Never forward it in your router.** Ports 80 and 443 serve your sites and don't lead to the admin page. To use another port, set `GATE_PORT` in `.env`.

To try it next to another proxy, set `HTTP_PORT` and `HTTPS_PORT` in `.env`.

## Move from Nginx Proxy Manager

The [trial checklist](docs/TRIAL.md) covers the whole move, including how to go back. This is only the import.

1. In `deploy/`, save its hosts to a file. The script signs in to its API and only reads, with SQLite as well as MySQL:

   ```
   sh export-npm.sh http://192.0.2.10:81
   ```

2. In Sockless Gate, choose **Hosts**, then **Import**, and pick `npm-export.json`. The page shows what is different for each host before anything is saved.
3. Delete the file. It can contain secrets from custom Nginx configuration.
4. Imported hosts are switched off. Check each one before you turn it on. One that uses the HTTP challenge can only get its certificate once port 80 leads here.

Redirections are imported too. Access lists, custom Nginx configuration, 404 hosts, streams and certificate files are not imported. Hosts with an access list are suggested as LAN only.

## Certificate issuers

Where automatic certificates come from. Admins find them under **Certificates**, **Certificate issuers**. Two are there to begin with, and you pick one per host. They start working once both are complete.

| Issuer | Use it for |
|---|---|
| `le`, with a DNS record | LAN-only hosts, wildcards, and all domains at a [supported DNS provider](src/Sockless.Gate/Domain/DnsProviders.cs). The admin page itself uses it, until you choose something else. Save the login for your provider first, at the bottom of the same page. |
| `le-http`, through port 80 | Public hosts whose DNS is somewhere without API support, such as Network Solutions. Port 80 must be reachable from the internet. |

- **Every change restarts Traefik.** All sites are unavailable for a few seconds.
- **Try a new DNS login** with *test certificates* first. Let's Encrypt limits how often you can ask for real ones.
- **If a certificate doesn't come**, the same page shows what Traefik says about it.

A domain elsewhere can use `le` as well, which it needs for wildcards and LAN-only hosts. Add a CNAME there once per hostname, pointing to a name in a zone at your supported provider:

```
_acme-challenge.app.example.com.  CNAME  app-example-com.acme.example.net.
```

For the wildcard `*.example.com`, the name is `_acme-challenge.example.com`.

**Coming from an older version?** Your issuers in `traefik.yml` keep working until you complete them in Sockless Gate, with the same email address, check and storage file. Certificates are kept. After that, the section in `traefik.yml` and the login in `.env` are no longer used, and you can remove them.

## Certificate of the admin page

By default it comes from the issuer `le`. That only works for a name in public DNS. For an internal name such as `gate.example.internal`, use a certificate from your own CA:

1. Under **Certificates**, upload one that covers the name in `GATE_HOSTNAME`. A wildcard is fine.
2. Under **Settings**, choose it for Sockless Gate. Ticking *Use it on every host it covers* during the upload does the same.

Traefik serves it within seconds, without a restart. The settings page shows which certificate browsers really get. If an issuer once made a certificate for exactly this name, Traefik keeps preferring that one to a wildcard.

## Sign-in through a provider

Optional. Users can sign in through an OpenID Connect provider such as Keycloak, Authentik, Authelia or Microsoft Entra ID. Local accounts keep working next to it.

1. At the provider, register an application with a client secret and the redirect address `https://<GATE_HOSTNAME>:8444/signin-oidc`.
2. Let it send the user's groups in a claim named `groups`. If it uses another name, set `OIDC_ROLE_CLAIM`.
   - Keycloak: add a *Group Membership* mapper to the client and turn off *Full group path*.
   - Entra ID: define app roles, assign them, and set `OIDC_ROLE_CLAIM=roles`.
   - If the provider needs an extra scope for groups, set for example `OIDC_SCOPES=openid profile groups`.
3. In `.env`, uncomment `COMPOSE_FILE` and the `OIDC_` lines and fill them in. You need at least one of the three groups.
4. If the provider's certificate comes from a company CA, put the CA certificate (PEM) in `secrets/ca/`.
5. Run `docker compose up -d`. The sign-in page now has a second button.

The provider decides the role, each time someone signs in. Sessions last at most 12 hours, so that is how long a removed group can still work; to end access at once, turn the user off under **Users**. Keep at least one local Admin for when the provider is down.

This gives Gate's container outgoing network access, which it doesn't have otherwise.

## Sign-in with Active Directory

Optional. Users type their domain name and password on the normal sign-in page. Local accounts keep working next to it.

1. In the domain, make a group for each role you want, such as `gate-admins`, and add users or other groups to it. Gate needs no account of its own.
2. In `.env`, uncomment `COMPOSE_FILE` and the `AD_` lines and fill them in. `AD_SERVERS` takes the domain controllers' names exactly as in their certificates. Set `AD_SHORT_NAME` if the name before the backslash (`CORP\anna`) isn't the first part of `AD_DOMAIN`.
3. Put the certificate of the CA that issued the controllers' certificates (PEM) in `secrets/ca/`. Gate only uses encrypted connections (LDAPS, port 636). A controller has a certificate for that when the domain has its own CA, or when you install one.
4. Run `docker compose up -d`.

To use it together with a provider, set `COMPOSE_FILE=compose.yaml:compose.oidc.yaml:compose.ad.yaml`.

- Accounts are shown as `anna@corp.example.com`. If a local account is also called `anna`, the short name means the local one, and the long name the one in the domain.
- The domain decides the role, each time someone signs in. Sessions last at most 12 hours. To end access at once, turn the user off under **Users**.
- Users can turn on two-factor sign-in in Gate, as with a local account.
- If Gate says that the domain can't be reached, `docker compose logs gate` tells why for each controller. Gate has to find their names through this server's DNS.

This gives Gate's container outgoing network access, which it doesn't have otherwise.

## Firewall levels

| Level | Stops | Use it for |
|---|---|---|
| Standard | Known exploits | Everything, to start with |
| Strict | Also SQL injection, scripting, path traversal and similar attacks | Sites where an occasional refused request is acceptable |
| Strict for Nextcloud | The same, with the exceptions Nextcloud needs | Nextcloud |
| Standard, trying Strict | Known exploits, and reports what Strict would refuse | A week or so before switching to Strict |
| Standard, trying Strict for Nextcloud | The same for Strict for Nextcloud | Nextcloud, before switching |

Strict can refuse normal use, such as saving a page that contains code. To find out first, choose **Standard, trying Strict** and use the site as usual for a week or so. **See what Strict would refuse** on the host's page then lists the paths and rules. Nobody is stopped or banned because of these reports. Attackers cause them too, so look at whether the path is one you use. An Admin can make exceptions there, and **Switch to Strict** turns it on.

Trying Strict takes as much processor time as Strict itself. When CrowdSec is too busy it skips some requests, and the page says how many.

If something is refused, **Blocked requests** shows the rule behind it. An Admin can then choose **Allow this** to skip those rules, for one path or the whole site. Only do that when you know the request was harmless.

Admins can also add rules of their own under **Firewall rules**, for example to refuse an old admin page. CrowdSec checks a rule before using it.

## When a visitor is refused

Ask for their IP address, then choose **Look up an address** under **Blocked requests** or **Bans**. The page shows:

- whether the address is banned, also by the community blocklist, with a button to lift the ban
- what was refused in the last 14 days, and why
- which sites let the address in now, and what stands in the way at the others

It links to what you can do about it, such as letting the address in for a while. Only Operators and Admins can use it.

Visitors need to give the address they had at that moment. A phone has another one on the mobile network than on Wi-Fi.

## Limits per visitor

A host can limit how many requests each visitor makes, and a path route can have a limit of its own. The main use is a sign-in page, where it stops someone from trying thousands of passwords:

1. Find the path that the sign-in form is sent to, for example with the network tab of your browser's developer tools.
2. On the host's page, choose **Add route**, enter that path and keep the backend.
3. Choose the limit for a sign-in page.

Refused requests are listed under **Blocked requests** as "Too many requests". Everyone behind one address, such as an office, shares a limit.

## Sign-in before a site

For apps without a good sign-in of their own. Visitors first sign in to a service that you run, such as [Authelia](https://www.authelia.com/) or [Authentik](https://goauthentik.io/). Its users have nothing to do with those of Sockless Gate.

1. Set up the service and give it a host of its own in Sockless Gate, so that visitors can reach its sign-in page. Protect that page with a [limit per visitor](#limits-per-visitor).
2. Under **Access policies**, choose **Sign-in services** and add it.
3. Choose it on the hosts that need it.

- **If the service is down**, nobody gets in to those hosts.
- **Phone apps and APIs** usually can't show the sign-in page. Add a path route for them with **No sign-in before this path**.
- **Authentik** needs such a path route for `/outpost.goauthentik.io` too, leading to Authentik, when it protects single applications.

This was tested with a stand-in, not with Authelia or Authentik themselves.

## Maintenance

While you work on a site, turn on **Maintenance** for its host. Visitors from outside then get a page that says it is back soon, with the status 503, which search engines understand. The local network still reaches the site.

To change the page, edit `deploy/pages/maintenance.html`. It works at once, without a restart.

## Temporary changes

- **A site:** on the host's page, choose **Change for a while**. Give it another access policy, or put it in maintenance, for an hour up to 30 days.
- **An address:** under **Access policies**, choose **Let in for a while** at a geo policy. The address then gets in through that policy whatever its country, on every host that uses it. Only Admins can do this.

The normal settings stay as they are and apply again when the time is up. You can also end a change earlier on the same page. The firewall and bans always apply.

If Sockless Gate isn't running when the time is up, the change ends when it is back.

## Alerts

Sockless Gate can tell you when something is wrong: a certificate that expires or doesn't arrive, Traefik or CrowdSec being down, a backend that doesn't answer, a site with many errors, an unusual number of blocked requests, or backups that stop. You get one message when a problem has lasted for a while, and one when it is solved.

1. In `.env`, add `COMPOSE_FILE=compose.yaml:compose.alerts.yaml`, with any other extra files in between. This gives Gate's container outgoing network access, which it doesn't have otherwise.
2. If the receiver's certificate comes from a company CA, put the CA certificate (PEM) in `secrets/ca/`.
3. Run `docker compose up -d`.
4. In Sockless Gate, choose **Alerts** and enter a webhook, a mail server or both. Then send a test message.

Without this, the same page still shows what is wrong. Messages name your sites, but never contain visitors' addresses.

To get a message every Monday about the week before, turn on **Send a summary every Monday** on the same page. It has the open problems, traffic, refused requests, errors, the busiest sites and the last backup. **Send last week's summary** shows what it looks like.

A backend counts as down when Traefik can't connect to it for a few minutes. Before you work on one, put its host in maintenance, and there is no alert.

**If Sockless Gate or the whole server is down, it can't tell you.** Let something outside check one of your sites.

## Update and restart from Sockless Gate

Optional. [Sockless Port](https://github.com/sockless-coding/sockless-port) can update and restart these containers when you ask for it in Sockless Gate, which has no Docker access itself.

1. In Sockless Port, adopt this installation as a stack. Open its **API** tab and create a token that may update and restart.
2. In `.env`, add `COMPOSE_FILE=compose.yaml:compose.port.yaml`, with any other extra files in between. This gives Gate's container outgoing network access.
3. If Sockless Port's certificate comes from a company CA, put the CA certificate (PEM) in `secrets/ca/`.
4. Run `docker compose up -d`, then choose **Services** in Sockless Gate and connect Sockless Port.

Updating this way gets newer images, not the files of a new release. For a release of Sockless Gate, follow the steps under [Update](#update).

## Let other programs read the hosts

Optional. [Sockless Nexus](https://github.com/sockless-coding/sockless-nexus) can show which sites are exposed, and which container and device each one leads to. For that, an Admin makes a token under **Users > Programs**. It is shown once.

```sh
curl -H "Authorization: Bearer sgt_…" https://gate.example.com:8444/api/v1/hosts
```

The token only opens this list: hostnames, backends, access policies, and whether the firewall and a sign-in service are in front. It can't change anything. Like the admin page, the address only answers on the LAN.

## On your phone

Sockless Gate works on a phone, and can be installed as an app. Both parts below need HTTPS with a certificate that the phone trusts (see [Certificate of the admin page](#certificate-of-the-admin-page)), and a name instead of an IP address.

- **Install it:** on Android, open Sockless Gate in Chrome and choose **Install app** in its menu. On an iPhone, open it in Safari and choose **Share > Add to Home Screen**. Without a connection to Sockless Gate, the app only says so. It keeps no pages on the phone.
- **Sign in with your fingerprint or face:** open your own name at the bottom of the menu, choose **Passkeys** and add one. Do that on the phone itself, or on any computer with a fingerprint reader, camera or PIN. It replaces your password and the code of two-factor sign-in.

A passkey belongs to the name in the address. After changing that name, sign in with your password and add new ones.

## Back up and restore

Both scripts are in `deploy/` and need only Docker and a shell.

```
./backup.sh
./restore.sh backups/sockless-gate-20261218-030000.tar.gz
```

- **A backup** is one file with the database, the encryption keys, the automatic certificates and your settings. Sites stay online. The newest 14 are kept in `deploy/backups`; set `BACKUP_DIR` and `KEEP` to change that.
- **The file contains passwords and private keys.** Anyone who has it can take over this installation. Store copies on another machine, and encrypt them if others can reach it.
- **Every night at 3:** add this with `crontab -e`, with your own path:

  ```
  0 3 * * * /srv/sockless-gate/deploy/backup.sh
  ```

- **If backups stop**, an alert says so when the last one is more than two days old. Under **Alerts** you can change the number of days, or turn it off if you back up in another way. Sockless Gate only knows that `backup.sh` finished, not whether the file or your copy of it still exists.
- **A restore** works on this server or a new one. On a new one, get the same or a newer version from Git first; you don't need to fill in `.env`. If its LAN address is different, put that first: `GATE_ADDRESS=192.0.2.20 ./restore.sh ...`. It replaces everything, including users and passwords, and saves what was there as `before-restore-...`. Sites are down for about a minute.
- **Not included:** the access log, CrowdSec's current bans, and the country database, which is downloaded again.

## Update

Releases are numbered by year, month and revision, such as `2026.12.1`. In `deploy/`:

```
./backup.sh
git fetch --tags
git checkout 2026.12.1
docker compose pull
docker compose up -d
```

- **The checkout** brings the matching Traefik and CrowdSec files. Git keeps your own edits, and stops if a release changed the same file.
- **Your `traefik/traefik.yml`** isn't touched. For visited pages, referring sites and browsers in the statistics, an installation from before they were added needs up to three more lines under `accessLog`, `fields`, `headers`, `names`, as in `traefik.example.yml`: `Sec-Fetch-Dest: keep`, `Referer: keep` and `User-Agent: keep`. Then run `docker compose restart traefik`.
- **Maintenance pages** come from a new container, `pages`, which `docker compose up -d` starts. Then run `docker compose kill -s HUP traefik`, so that Traefik reads its changed files.
- **The admin page moved to its own port.** An installation from before that needs three changes, before `docker compose pull`:
  1. In `.env`, add `GATE_ADDRESS=` with this server's LAN address.
  2. In `traefik/traefik.yml`, add the entry point `admin`, as in `traefik.example.yml`.
  3. With an OpenID Connect provider, change the redirect address there to `https://<GATE_HOSTNAME>:8444/signin-oidc`.

  Afterwards the admin page is at `https://<GATE_HOSTNAME>:8444`.
- **The admin page's certificate** is now chosen under **Settings**. It stays with the issuer `le` until you change it. If you edited `traefik/dynamic/gate.yml`, take over the new `tls: {}` there. Then run `docker compose kill -s HUP traefik`.
- **Trying Strict** needs the new files for Traefik and CrowdSec. Before you choose that level for a host, run `docker compose up -d` and then `docker compose kill -s HUP traefik`. Without them, Traefik doesn't serve the host.
- **The alert for missing backups** starts with the first update that has it. It says that there is no backup yet until `backup.sh` has run once more.
- **The alert for backends that don't answer** is on after updating. Traefik then opens a connection to each backend every minute, which some apps mention in their log.
- **To stay on one release**, set `GATE_VERSION` in `.env`. Otherwise `docker compose pull` gets the newest image.
- **To go back** to an older release, restore the backup you made before updating. An older version can't read a newer database.

## Operate

- **After editing** `crowdsec/`, run `docker compose restart crowdsec`.
- **After editing** `traefik/dynamic/`, run `docker compose kill -s HUP traefik`. After editing `traefik.yml`, run `docker compose restart traefik`, or restart Traefik under **Services**.
- **If you lose your phone**, sign in with a recovery code, or ask another Admin to turn two-factor sign-in off for you. If you are the only Admin, run this in `deploy/`, with your username:

  ```
  docker compose exec db psql -U gate -d gate -c "WITH u AS (UPDATE \"AspNetUsers\" SET \"TwoFactorEnabled\" = false WHERE \"NormalizedUserName\" = upper('admin') RETURNING \"Id\") DELETE FROM \"AspNetUserTokens\" WHERE \"UserId\" IN (SELECT \"Id\" FROM u)"
  ```

- **If the admin page is unreachable**, check that you use port 8444, that the server still has the address in `GATE_ADDRESS`, and `traefik/dynamic/gate.yml`. None of that depends on Sockless Gate.
- **If the server gets another LAN address**, change `GATE_ADDRESS` in `.env` and run `docker compose up -d`. Until then Traefik can't start, so no site works after a restart.
- **If CrowdSec is down**, hosts with the firewall block visitors by default. Change that for all hosts under Settings, or for one host on its own page.
- **Restart Traefik only while Sockless Gate is running.** Traefik keeps its routes when Sockless Gate stops, but not through a restart of its own.

- **Visitors' addresses** are in Traefik's access log for at most two days, and in the list of blocked requests for 14 days. The log also holds full request addresses and the address of the page a visitor came from. Visited pages and referring sites are counted without visitors' addresses, for 31 days.

## Develop

`run.bat` starts the complete stack on a Windows PC with Docker Desktop, with a test site and a test certificate authority. See [dev/README.md](dev/README.md).

`dotnet build` and `dotnet test` need the .NET 11 SDK and Docker. After changing anything in `deploy/`, also run the [checks of the whole stack](tests/Sockless.Gate.StackTests/README.md). The design is in [docs/DESIGN.md](docs/DESIGN.md), and where the project stands in [docs/STATUS.md](docs/STATUS.md).

### Make a release

On GitHub, choose **Actions**, **Release**, then **Run workflow** on `main`. It runs all tests, publishes `ghcr.io/sockless-coding/sockless-gate` and adds a tag and a release with the list of commits. It picks the version itself: the revision starts at 1 every month.

## Licence

MIT. The fonts in `wwwroot/fonts` are under the SIL Open Font License, and the icons are [Heroicons](https://heroicons.com) (MIT). Charts use [Chart.js](https://www.chartjs.org) (MIT), and pages are loaded with [htmx](https://htmx.org) (0BSD).
