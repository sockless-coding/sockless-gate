# Sockless Gate: design

Status: first milestone built, except that it has not yet run next to Nginx Proxy Manager with real hosts. The files in `deploy/` have been run end to end with test certificates and backends, and replace the samples this document used to contain.

## Goal

A secure reverse proxy with automatic TLS for self-hosted systems, where WAF and country filtering are chosen per host, managed from a LAN-only app.

Out of scope: tunnels, user/identity management for the proxied apps, Kubernetes. Gate can put a sign-in service in front of an app, but doesn't manage its users.

## Decided

- Traefik (Docker) does routing and TLS. CrowdSec provides the WAF (AppSec) and IP reputation.
- The controller is a custom application that controls both Traefik and the WAF.
- Stack: C# on .NET 11 with ASP.NET Core, structured as vertical slices.
- Authentication is required, with role-based authorization.
- Local accounts come first, with OpenID Connect and Active Directory as options next to them.
- Everything is deployed as a Docker stack.
- Traffic and block statistics are collected and shown in an easy overview.
- The UI follows a separate design document in its own repository (reference in `CLAUDE.md`).
- Name: Sockless Gate. Repo: `sockless-gate`. Licence: MIT.
- It replaces an existing Nginx Proxy Manager install with about 11 hosts.
- The UI is built with Razor Pages.
- Certificates are either automatic (ACME, by Traefik) or uploaded. See Certificates.
- The roles below, including certificate permissions.
- Retention times and log rotation, see Statistics.
- What happens while CrowdSec is down is a setting: a general default (block, until an Admin changes it) and an optional choice per host.
- Backends run on more than one machine, so Docker labels alone are not enough.

Pangolin was considered and rejected as far more than needed.

## Proposed

### Architecture

```
Internet -> Traefik (80/443) -> backends
              |  ^
              |  +-- polls GET /traefik/config -- Sockless Gate (LAN only) -- database
              +----- bouncer plugin ------------- CrowdSec (LAPI + AppSec)
```

- Traefik's own API is read-only. Routes come from *providers*, so Sockless Gate acts as Traefik's HTTP provider.
- Traefik's file provider runs alongside it and holds what must survive a controller outage: the WAF middleware, `lan-only`, TLS options, the dashboard and any critical hosts.
- Generated routes refer to file-defined middlewares with the `@file` suffix, for example `waf@file`.
- The WAF middleware stays in the file provider because its config contains the CrowdSec key.

### Solution layout

```
src/Sockless.Gate/
  Program.cs
  Features/
    Hosts/            create, update, delete, list and get hosts; path routes; status; import
    Policies/         access (geo) policies
    TemporaryChanges/ access, maintenance and addresses that end by themselves
    Certificates/     upload, replace, delete and list; publishing to Traefik
    TraefikConfig/    GetConfig (polled by Traefik), generation, final check
    Users/            users and roles
    Auth/             setup, sign in, sign out, change password
    Alerts/           finding problems and telling about them
    Audit/            audit log, undoing a change
    Settings/         general settings
    Statistics/       overview, blocked requests, collection from the access log
    Decisions/        list, add and lift bans
    AddressLookup/    why an address was refused
    SignInServices/   services that visitors sign in to before a site
    FirewallRules/    rules of your own, handed to CrowdSec
    Issuers/          certificate issuers and DNS logins, handed to Traefik
    Services/         state and restart of Traefik and CrowdSec, and containers through Sockless Port
  Integrations/       Traefik API client, CrowdSec LAPI client, Active Directory client, Sockless Port client, webhook and email
  Domain/             entities and rules shared by slices
  Common/             database, options, sign-in, layout, RoutingChange
tests/Sockless.Gate.Tests/        the app alone, with a throwaway database
tests/Sockless.Gate.StackTests/   the whole installation from deploy/, run separately
```

One deployable project to start with.

### UI and database

- **Razor Pages.** Each page and its handler sit together in their slice.
- **htmx** loads links and forms inside the signed-in pages and replaces only the content, so the menu stays in place. Handlers always return whole pages and know nothing about it; everything also works without script. There is no other client-side framework.
  - `wwwroot/js/navigation.js` falls back to a normal page load when the answer is an error, the sign-in page, or has another menu or other files than the open page (changed role, updated Gate). Signing in and out are always normal page loads.
  - htmx's history cache is off. It would keep page content, such as visitors' addresses and recovery codes, in the browser's storage. Back and Forward fetch the page again.
- **On a phone** it is the same page, with a menu that slides in. Gate can be installed as an app. Its service worker (`wwwroot/sw.js`) keeps only the page that says Gate can't be reached, never other pages: they would stay on the phone after signing out.
- **PostgreSQL.** Handles steady statistics writes next to config reads.

### Sign-in

- ASP.NET Core Identity with local accounts, cookie sessions, and lockout after failed attempts. Optional two-factor sign-in with an authenticator app (TOTP) and ten recovery codes.
- Two-factor sign-in is each user's own choice. Setting it up, turning it off and making new codes need the password. Wrong codes count towards the same lockout as wrong passwords.
- The authenticator key is encrypted with Data Protection and recovery codes are stored as hashes; Identity would store both as plain text. An Admin can turn it off for someone who lost their phone, and `README.md` has a command for when that is the only Admin.
- **Passkeys** sign in with the fingerprint, face or PIN of a device, in place of the password and the code. That check is always asked for, so a passkey counts as both steps. Adding or removing one needs the password. They are only for local accounts, because a provider or domain decides at every sign-in whether someone may come in. A new password set by an Admin removes them.
- Roles are stored locally. A provider's groups map onto the same roles, so authorization code doesn't know the difference.
- At least one Admin with a password always remains, so an outage of the provider can't lock everyone out.

### Sign-in through OpenID Connect

Optional, through `deploy/compose.oidc.yaml`. Tested with Keycloak 26.8.3; other providers are untested.

- **Network.** Gate has to contact the provider, so the extra file adds an outgoing network. Without it Gate stays on its two internal ones.
- **Accounts** are made on first sign-in and recognised by the provider's address and permanent identifier. They are never matched with a local account by name, because someone who can choose a name at the provider could then take that account over. If the name is taken, sign-in is refused.
- **Roles** come from a claim with groups, at every sign-in. The highest matching group wins, and none means no access. A changed or lost role also ends the user's other sessions. An Admin can turn an account off, but not change its role.
- **Sessions** end 12 hours after signing in, also while in use, because the groups are not checked in between. The cookie's own expiry isn't enough: the security stamp check renews it on every request.
- These accounts have no password. Password sign-in treats them as unknown, so they can't be locked by guessing. Two-factor sign-in is left to the provider.
- Authorization code flow with PKCE. The sign-in page uses a link, because the content security policy stops a form from leading to another site.
- Signing out of Gate doesn't sign the user out of the provider.

### Sign-in with Active Directory

Optional, through `deploy/compose.ad.yaml`. Accounts, roles, sessions and the network follow the same rules as with OpenID Connect (`Features/Auth/ExternalAccounts`). Tested with a Samba domain controller.

- **How.** Gate signs in to a domain controller as the user and reads that user's groups. It needs no account in the domain, so there is no password to keep. The domain works out nested groups (`tokenGroups`).
- **Encrypted only.** LDAPS with a checked certificate; there is no setting for anything less. StartTLS is not supported.
- **The password has to belong to the account that was found.** `name@domain` can also be another user's principal name, so Gate signs in a second time as exactly that object.
- An empty password is refused before it is sent: LDAP would take it as an anonymous sign-in and accept it.
- **Names** include the domain (`anna@corp.example.com`). A short name that a local account has means the local one, and its password is never sent to the domain.
- **Recognised** by the object's GUID, so a new person with an old name doesn't get the old account.
- **Wrong passwords** count in the domain, and for known accounts here as well. After five, Gate stops asking the domain for 15 minutes. Only one controller is asked when it refuses, or each would count.
- **Two-factor sign-in** is Gate's own, because the domain has none for this.

### Deployment

See `deploy/compose.yaml` and the steps in `README.md`. Image and plugin versions are pinned.

- Only Traefik publishes ports. The UI is reached through a file-provider route with `lan-only` and TLS, so it doesn't depend on the config it generates.
- The UI has its own entry point, `admin` (port 8444), published only on the server's LAN address (`GATE_ADDRESS`). The public port 443 has no route to it, so a mistake in `lan-only`, or a proxy that hides visitors' addresses, doesn't expose it. `lan-only` stays as a second check. Generated routes only use `websecure`.
- `GATE_ADDRESS` has no default, because every network would be the only possible one. Docker can't start Traefik when the server doesn't have that address, so it has to be fixed.
- Traefik runs under `run.sh`, which can restart it without restarting the container. It passes `HUP` and `USR1` on.
- If Traefik is down, the UI is unreachable. Recovery is by editing the file-provider config on the host; document this.
- `/traefik/config` must not be reachable through that UI route: the router rule excludes the path in any case, Gate refuses it under its own hostname, and it needs the shared secret.
- Persist the Data Protection keys (`gate-keys`), otherwise every redeploy signs everyone out and uploaded private keys can no longer be read.
- The app only answers to its own hostname (`AllowedHosts`), so a generated route can never expose it. Its own containers are also refused as backends.
- The app retries while the database starts. Until it has read valid config, the config endpoint returns an error, never an empty result.
- Traefik's static file isn't templated, so the config key is written in `traefik.yml` itself. Commit `traefik.example.yml`; keep the real file, `.env` and `secrets/` out of Git.
- Releases are made by hand with `.github/workflows/release.yml` and numbered year.month.revision. The image is for x64 only.
- `backup.sh` and `restore.sh` save and put back the database, `gate-keys`, `acme` and the settings. The `certificates` volume is left out, because Gate writes it again from the database. `gate-keys` and the database belong together: without the keys, uploaded private keys and two-factor sign-ins are lost.
- Restore loads the database under another name and swaps it only when that worked. It also sets the database password and CrowdSec's bouncer key again, because existing volumes keep the old ones.

### Roles

| Action | Viewer | Operator | Admin |
|---|---|---|---|
| See hosts, status and statistics | yes | yes | yes |
| See client IPs in blocked requests | no | yes | yes |
| Look up why an address was refused | no | yes | yes |
| See visited pages | no | yes | yes |
| See what Strict would refuse | no | yes | yes |
| Add, edit and remove hosts | no | yes | yes |
| Assign existing policies to hosts, also for a while | no | yes | yes |
| Let an address in through a geo policy for a while | no | no | yes |
| Create or change policies, sign-in services and WAF settings | no | no | yes |
| See, add and lift bans | no | yes | yes |
| See certificates and expiry | yes | yes | yes |
| Assign certificates to hosts | no | yes | yes |
| Upload, replace and delete certificates | no | no | yes |
| Switch off firewall rules for a host | no | no | yes |
| Make firewall rules | no | no | yes |
| Set up certificate issuers and DNS logins | no | no | yes |
| Restart Traefik, reload CrowdSec, update containers | no | no | yes |
| See alerts and choose who gets them | no | no | yes |
| Change general settings | no | no | yes |
| Manage users and roles | no | no | yes |
| Read the audit log, and undo changes | no | no | yes |

- Use named authorization policies per capability, not role names scattered through endpoints.
- Deny by default with a fallback policy that requires authentication.
- Exceptions: sign-in (with a passkey too), its second step and the return from the OpenID Connect provider (`/sign-in/external` and `/signin-oidc`), first setup, static files (styles, fonts, icons, and what a browser needs to install Gate as an app), the health check, `/traefik/config`, which uses its own shared secret, and `/api/v1/hosts`, which other programs read with a token. An Admin makes those tokens under Users > Programs. A token only opens that list, only its hash is stored, and the list has no keys, headers or addresses of visitors in it. Like the rest of Gate, it is only reachable from the LAN.
- First run creates one Admin through a one-time setup step, which asks for the `GATE_SETUP_CODE` from `.env` and disappears once a user exists. No default password. The last Admin can't be removed.

### Certificates

Each host uses one of two kinds:

- **Automatic (ACME).** Traefik requests and renews them, so renewals don't depend on this app. Admins set up where they come from; see "Managing Traefik and CrowdSec from the UI". A company CA that supports ACME is just another issuer. Issuers with the DNS challenge can also request a wildcard.
- **Uploaded**, from a company CA or commercial provider. PFX/P12, or PEM/DER files with a separate key. The app checks that key and certificate belong together, orders the chain, drops the root and refuses certificates that are expired or don't cover the host.

The domains are at Loopia and Network Solutions. Loopia has an API that Traefik supports. Network Solutions is not among the supported providers, so its domains either use the HTTP challenge (`le-http`) or delegate `_acme-challenge` to a Loopia zone with a CNAME. Neither has been tried against the real providers yet.

How uploaded certificates reach Traefik:

1. The private key is stored in the database, encrypted with Data Protection. It is never shown, logged or audited.
2. A worker writes the certificates in use, and a `certificates.yml` that lists them, to the `certificates` volume. Traefik only accepts certificates from its file provider, so the config endpoint is not an option even apart from the rule about secrets.
3. Replacing a certificate writes new file names, so Traefik notices. It is served within seconds, without a restart.

Gate's own address can use either kind as well, or none. An Admin chooses it under Settings (`RoutingSettings`).

- `gate.yml` has `tls: {}` and names no issuer, so the admin page stays reachable whatever is chosen. At worst it has Traefik's self-signed certificate.
- For an issuer, Gate writes a router to `certificates.yml` that only makes Traefik request the certificate. It is on the `admin` entry point, LAN-only, and leads to `noop@internal`.
- Whether an uploaded certificate covers the address is checked when it is chosen or replaced, not on every poll. Otherwise a new `GATE_HOSTNAME` would stop the config for every site.
- New installations, and those from before this choice, begin with the issuer `le`.

Traefik picks certificates by server name across all hosts. An uploaded certificate that also covers an ACME host wins or competes there; the host page warns about it and shows what is really served.

### Firewall levels

Each host with the WAF on has a level. Operators choose it per host; Standard is the default.

| Level | Rules | CrowdSec port |
|---|---|---|
| Standard | Known exploits and a few generic rules. Does not stop generic SQL injection, scripting or path traversal | 7422 |
| Strict | Adds the OWASP Core Rule Set 4.31, blocking | 7423 |
| Strict for Nextcloud | Strict, with the OWASP project's exceptions for Nextcloud | 7424 |
| Standard, trying Strict | Standard, and reports what Strict would refuse. See "Trying Strict" | 7425 |
| Standard, trying Strict for Nextcloud | The same for Strict for Nextcloud | 7426 |

- Every level is its own listener in `crowdsec/acquis.yaml` and its own middleware, times two for the outage choice. The app only picks a middleware name.
- Exception packages load into the OWASP rules for every listener. `gate-no-exceptions.yaml` switches them off for plain Strict. Adding one for another app means: install it, add it there, and add a level.
- Strict allows PUT, PATCH and DELETE, which the OWASP defaults refuse.
- A request the OWASP rules refuse doesn't count towards a ban when it submits content, because it may be a false alarm (`DISABLE_SCENARIOS` and `parsers/gate-refused.yaml`). Attacks in the address still lead to a ban through the access log.
- On a Strict host, exploit probes are reported as OWASP matches, so two of them don't ban the visitor as they do on Standard. They are refused all the same.
- Inspecting JSON on Strict takes about 3.5 seconds per MB (file uploads are fast). Bodies are therefore inspected up to 1 MB; a larger JSON body passes without its content being checked. Each listener inspects four requests at once, so a slow one doesn't hold up the rest.
- Requests with more than 10,000 values are refused on every level. CrowdSec's default is 1,000.

### Trying Strict

A host on Standard can also report what Strict would refuse, so that false alarms show up before they stop anyone. There are two variants, `Standard, trying Strict` and `Standard, trying Strict for Nextcloud`. They are levels like the others: a listener (ports 7425 and 7426), middlewares and an entry in `FirewallLevel`.

- **Nobody waits for it.** Standard answers first. CrowdSec then runs the OWASP rules out of band (`gate-try-strict.yaml`), so they can't refuse or delay the request.
- **Reports never lead to a ban.** `gate-try.yaml` sends each match as an alert, which has no decision, and cancels the event that scenarios read. Known exploits still count, because Standard refuses those.
- These listeners leave out `crowdsecurity/appsec-default` and name its blocking rules themselves (`gate-try.yaml`). It also runs experimental rules out of band. One matches every request without a `User-Agent`, and the OWASP rules then never see it, so nothing a script or app sends that way was reported.
- Attacks in the address still count in the access log, as on every level: four with `../` or `/etc/passwd` in a short time are a ban, and so is a single one for Log4j.
- A request that Standard refuses is not tried. The first pass marks it with CrowdSec's request score, which the second pass reads.
- Exceptions apply to both passes, so one can be made and tested before switching.
- **No reports is not proof.** CrowdSec skips requests when more than 64 wait for one of the four inspectors. It counts them, for all hosts on the level together and since it started. The page shows that number, from CrowdSec's metrics (port 6060, internal network).
- It takes as much processor time as Strict. Bodies are inspected up to 1 MB, by Standard's rules too, because up to 256 requests wait in memory.

A worker (`Features/Statistics/CollectStrictTrial`) reads the alerts every 10 seconds and adds them up per host, day, path and rule. CrowdSec itself keeps 5,000 alerts at most.

- Only the path and the rules are stored: no address, query string or matched content. Parts of a path that look like a key are replaced, as for visited pages, and only Operators and Admins see it.
- Paths are made up by attackers too. After 200 per host and day, the rest are counted together.
- At most 1,000 alerts are read each time, so an attack can make the totals too low.
- Kept for 14 days. If collecting fails, nothing else is affected.

The page `/hosts/{id}/strict-trial` lists the paths, leads Admins to the exception form with the rules filled in, and has a button that switches the host to Strict. What an exception covers disappears from the list.

Coraza inside Traefik was tested as an alternative and rejected: the plugin returned errors for uploads of 10 KB and more, used 1.1 GB when idle and ran out of 4 GB under load from 20 clients.

### Firewall exceptions

An Admin can switch off single firewall rules for a host, or for one path of it, when they refuse normal use. A blocked request links to the form and fills it in.

- CrowdSec reads its rules from files and would need a reload for every change. Instead, Traefik tells it with each request which rules to skip, in the header `X-Gate-Rules-Off` (`rule|path,rule|path`). `crowdsec/appsec-configs/gate-exceptions.yaml` applies it. Changes work within seconds, without a reload and without access to CrowdSec's files.
- **Visitors must not be able to send that header.** The normal middlewares (`waf@file` and so on) are chains that remove it before inspecting. Only the `-with-exceptions` variants accept it. Gate uses those only for hosts with exceptions, directly after a middleware that overwrites the header, and removes it again before the backend. The final check refuses any router where that order is broken.
- Hand-written routes must use the normal names.
- Only rules that look for one kind of attack can be skipped: OWASP 911000 to 948999, and CrowdSec's `vpatch-` and `generic-` rules. Skipping the rules that prepare the inspection or add up the score would switch off the whole firewall.
- A path covers itself and everything below it, not its neighbours. Path routes follow their host.

### When CrowdSec is down

A host with the WAF on either blocks visitors or keeps serving without inspection. Admins set the default under Settings; Operators can override it per host. Path routes follow their host.

- Each firewall level has two middlewares in the file provider, such as `waf@file` and `waf-serve-on-outage@file`. They differ only in `crowdsecAppsecUnreachableBlock`.
- Both count as the WAF in the rule that every route needs the WAF or LAN-only.
- Both use `updateMaxFailure: -1`, so the ban list in Traefik's memory stays in use when it can't be refreshed. A restart of Traefik during the outage loses it.
- If only the ban list API fails while inspection still works, hosts stay up in both cases.
- If CrowdSec hangs instead of stopping, each request waits for the plugin's timeout (10 seconds) before the choice applies.

### Statistics

**Source:** Traefik's JSON access log, which Gate mounts read-only. Statistics never affect routing: if collection fails, the overview says so and everything else carries on.

**Outcomes**, and how they are recognised:

| Outcome | In the log |
|---|---|
| Served | Everything else, including a backend's own 403 or 404 |
| Backend error | Status 500 or higher |
| Country | No origin status, 403, `request_X-Geoblock-Decision` starts with `block:`, and the router has a geo policy |
| Firewall | No origin status and `downstream_X-Gate-Remediation` is set |
| Banned address | The same, with status 429. Also covers visitors refused because CrowdSec was down; the plugin doesn't tell these apart |
| Maintenance | `ServiceName` is `maintenance@file`. Otherwise Traefik logs the page like an error of the backend |
| Outside the LAN | No origin status, 403, and the router is LAN-only |
| Too many requests | No origin status, 429, no `downstream_X-Gate-Remediation`, and the router has a limit |

- The bouncer reports `ban` for both firewall blocks and bans. `remediationStatusCode: 429` applies to bans only, and that is what tells them apart.
- Visitors and backends can send these headers themselves. "No origin status" means the request never reached the backend, so one of our middlewares must have answered it.
- The country comes from `request_X-Ipcountry` (note the capitals), except on LAN-only routers, where no lookup overwrites what the visitor sent.

**Collection**

1. A worker reads new lines every 10 seconds and follows the log across rotation. It recognises a file by its first line.
2. Each request is added to a minute, an hour and a day total per host, outcome and country. There is no separate roll-up.
3. The totals and the read position are saved in one transaction, so a restart neither loses nor repeats anything.
4. Blocked requests are also stored one by one, at most 100 per host and minute, so an attack can't fill the database. The totals count all of them.
5. Pages read the totals, never the log. The tables have no foreign keys to hosts, so statistics can't hold up a routing change.

**Page views** (`Visits`) are counted in the same way, per page, referring site, browser and operating system.

- A page view is a served `GET` with `Sec-Fetch-Dest: document`, which browsers send for the page itself. That leaves out images, scripts, API calls and most bots. Redirects and error pages don't count.
- Only the name of the referring site is stored, without `www.`, and nothing when it is the same site. Visitors can make it up, so it is shown as text and never as a link.
- Share links and password resets can carry a key in the path. Parts that look random are stored as `…`. That is a guess, so only Operators and Admins see pages.
- Browser and system come from `User-Agent` and are stored as a name from a fixed list (`Browser`), without the version. The header itself is not stored, because it can help to recognise someone. It is a guess: Brave and Vivaldi usually look like Chrome, and iPads like Macs.
- Visitors can also make up pages. At most 100 pages and 100 sites count per host and minute, and 200 of each are kept for every hour and day that has ended.
- It needs `Sec-Fetch-Dest`, `Referer` and `User-Agent` in the access log. Installations from before this add them to `traefik.yml` by hand.

**Pages:** `/overview` for all hosts, `/overview/{host}` for one, `/blocked` for single requests. Each has requests and blocks over time, reasons, countries, referring sites, browsers, operating systems, visited pages, errors and response times, for 24 hours, 7 days or 30 days. Charts have one series each in the accent colour: the theme's first two series colours look the same to colour-blind readers.

**Retention:** minutes 48 hours, hours 31 days, days 1 year, page views at most 31 days, single blocked requests 14 days. Everything about a deleted host goes within the hour.

**Privacy:** client addresses are only in the blocked requests and only shown to Operators and Admins. The query string is dropped, because it can contain tokens. The access log itself holds every address and `User-Agent`, for at most two days.

**Log rotation:** `traefik/rotate.sh` runs inside Traefik's container, daily or at 100 MB, and keeps one old file. It tells Traefik to open a new file with `USR1`. A separate helper container was tried and didn't come back after Traefik restarted. If Gate is off for longer than one rotation, the requests of the missed file aren't counted.

### Alerts

A worker (`Features/Alerts`) looks for problems every minute and sends a webhook or an email. Sending is optional, through `deploy/compose.alerts.yaml`, which adds an outgoing network; the page shows the problems in any case.

| Problem | When |
|---|---|
| Uploaded certificate | 30 days before it expires, again at 7 days, and when it has expired |
| Automatic certificate | Less than a tenth of its lifetime left, which means that renewing failed for a while. Or none at all for 30 minutes |
| CrowdSec, Traefik, or a route that Traefik doesn't serve | Lasted 3 minutes |
| A backend that doesn't answer | Lasted 3 minutes, on top of the minute between checks. Not for hosts in maintenance |
| Config refused by the final check | Lasted a minute |
| Errors | At least 20 in 10 minutes, and a quarter of what wasn't refused |
| Blocked requests | At least 300 in 10 minutes, and 10 times as many as usual in the last 7 days |
| Statistics stopped | Lasted 10 minutes |
| Backups stopped | The last one is more than 2 days old (an Admin can change that), or there was none for as long |

- **One message when it starts and one when it is solved.** It is solved when it stayed away for 10 minutes, so a problem that comes and goes is one problem. Open ones are in the database, so a restart doesn't repeat them. What can't be checked, such as routes while Traefik is down, stays as it was.
- A message that reaches neither receiver is sent again every minute. When one of two gets it, it isn't repeated for the other; the page says what went wrong.
- **Messages never contain visitors' addresses**, because they leave the server.
- The address of a webhook is a secret, so it is encrypted, never shown, and left out of the log. A saved mail password is only sent to the server it was entered for, and never unencrypted.
- Other slices report problems of their own on `Common/ProblemBoard`.
- **Backends are checked by Traefik**, because Gate can't reach them. Every minute it opens a connection to each address and closes it again, without sending a request. That doesn't notice an app that accepts connections but only gives errors; the alert about errors does.
  - Traefik takes a service offline when its check fails, so the checks have TCP services of their own (`check-...`). A wrong result can cost an alert, never a site.
  - Traefik only checks services that a router uses. These routers are on the unpublished entry point `control` and refuse every address (`gate-nobody`). The final check refuses any config where that isn't so. They are the only routers without the WAF or LAN-only.
  - After every change of the config, Traefik calls all backends "UP" until its next check. The 10 minutes above keep that from looking solved.
  - Hosts with the same address share one check and one alert. The alert names the hosts, not the address.
- Gate can't see backup files. `backup.sh` writes the time and size of each finished backup to the table `LastBackup`, and `restore.sh` does so too, because the restored database only knows of earlier ones. If that fails, the backup still counts as made. Whether the file still exists isn't checked.
- Gate can't report its own outage. `README.md` says so.
- **Weekly summary** (`SendWeeklySummary`): optional and off at first, to the same receivers. It has the open problems, requests compared with the week before, refusals per reason, errors, the busiest sites and the last backup. No addresses and no pages.
  - It covers Monday to Sunday in UTC, because it reads the totals per day, and is sent on Monday from 06:00 UTC. When Gate was off then, it is sent as soon as Gate is back. The Monday it was due is stored, so a restart doesn't repeat it.
  - The comparison is left out until the whole week before was counted.
  - Problems that were solved during the week are not in it, because alerts are deleted when they are solved.
- Email uses MailKit (MIT). .NET's own mail client can't use TLS from the start, and Microsoft advises against it.

### Bans and firewall rules

Gate has its own CrowdSec login (`gate`, password in `CROWDSEC_PASSWORD`). A bouncer key can only read current bans; the rule behind a refused request and lifting a ban need a login. The login can change any ban, so it is used only on the internal network. CrowdSec's image creates it from `AGENT_USERNAME` and `AGENT_PASSWORD` at every start; its own agent has a separate one. Without it, or while CrowdSec is down, the pages say so and everything else works.

- **Bans** (`/bans`, Operators and Admins): bans decided on this server, with reason and time left. The community blocklist is left out. Lifting a ban ends all bans of that address or range; Traefik follows within a minute. The audit log gets a shortened address, because it is kept for good.
- An empty value would make CrowdSec delete every ban, so only a valid address or range is passed on.
- **Rules:** the access log doesn't say which rule refused a request. A worker looks refused requests up in CrowdSec's alerts and matches them on address, host, method, path and time. Only the rule and the name of the field are stored. CrowdSec's own records also hold the matched content and the query string; those stay there.

### Looking up an address

`/blocked/address` answers "why was I blocked?" (`Features/AddressLookup`, Operators and Admins). It changes nothing itself and links to the pages that do.

- **Bans** come from CrowdSec: of the address, of a range around it, and from the community blocklist, which `/bans` leaves out. CrowdSec returns the whole list the address is on (about 4 MB and half a second for 25,000 addresses, measured with 1.8.3), so Gate picks the matching ones. It also returns bans that were just lifted; those are recognised by their time.
- **Refused requests** are the stored ones of the last 14 days, grouped by host, reason and rule. For IPv6 the whole /64 counts, because a visitor's address changes within it.
- **Each site now** is worked out from the settings (`SiteAccess`) and has to agree with `TraefikConfigGenerator`.
  - Only Traefik has the country database. Gate knows the country from a refused request or a ban, and otherwise says that it isn't certain. The same goes for local addresses, because only `middlewares.yml` says which ones are the LAN.
- Served requests and backend errors are not stored with an address, so there is nothing to find about them.

### Limits per visitor

Traefik's `rateLimit`, chosen from three fixed sizes (`Domain/RateLimit`) per host, with an own choice per path route.

- It comes after the access policy and before the WAF, because refusing a request is less work than inspecting it.
- Traefik counts per router, so hosts and path routes don't share a count although they share the middleware.
- An IPv6 visitor is a /64. A single address would be no limit at all, because one connection usually has that many.
- The counts are in Traefik's memory, and start again when it restarts.

### Sign-in before a site

A host can ask visitors to sign in to a service such as Authelia or Authentik first, through Traefik's `forwardAuth`. Admins add services (`Features/SignInServices`); Operators choose one per host.

- It comes after the WAF, so attacks don't reach the service uninspected. While the service is down, Traefik refuses everyone.
- **Visitors must not be able to claim an identity.** The backend trusts headers such as `Remote-User`. Traefik replaces the exact name only, but many backends read `Remote_User` as the same header, so Gate removes every spelling first. That also happens on path routes without sign-in.
- A service that is in use can't be deleted, because that would open its hosts.
- Statistics count a refusal by the service as served. On a LAN-only router, a 403 from it counts as "Outside the LAN", because the log doesn't tell them apart.
- Tested with a stand-in, not with Authelia or Authentik.

### Maintenance

A host in maintenance shows a page to visitors from outside and stays open for the LAN.

- Gate is never in the request path, so it can't serve the page. A small container, `pages`, does (busybox, read-only, on the internal network). If it is down, visitors still don't get through, and see "Bad Gateway".
- `maintenance@file` refuses everyone outside the LAN with status 510, and turns exactly that status into the page with status 503. It comes first; the normal protection follows for those who get through.
- The LAN ranges are the ones of `lan-only`, so they are only written down once.
- LAN-only hosts and path routes don't get it. The LAN would always pass, and outsiders don't need to know.

### Temporary changes

A host can have another access policy or a maintenance page for a while, and a geo policy can let in an address for a while (`Features/TemporaryChanges`). It lasts from an hour to 30 days.

- **It is stored next to the normal setting**, which stays as it is. `TraefikConfigGenerator` decides at every poll which one applies. Nothing has to be put back at the end, and edits made in the meantime stay.
- It ends within seconds, at Traefik's next poll. **If Gate is down at that moment, the change lasts until it is back**, because Traefik keeps the last config. The pages say so.
- `RoutingState.Validate` checks the temporary policy next to the normal one, whatever the time is. So a site without the WAF can't be opened for a while, and neither the start nor the end can break a rule.
- Path routes with a policy of their own keep it.
- A worker (`EndTemporaryChanges`) clears what is over and writes the audit entry, as `system`. Nothing depends on it.
- Undoing a change never brings back something temporary that is over by now.

### Redirects

A host either has a backend or redirects to another address. It keeps its certificate, access policy, firewall and statistics, and path routes still lead to their own backends.

- The router has Traefik's `redirectRegex` as its last middleware and `noop@internal` as its service, which is never reached. The final check refuses that service without a redirect.
- An address that leads back to the same host is refused. Circles over several hosts are not detected.

### Import from Nginx Proxy Manager

`deploy/export-npm.sh` saves the answers of Nginx Proxy Manager's API to a file, and an Operator or Admin uploads it under `/hosts/import`.

- **A file, not a connection.** Gate's container is only on internal networks and can't reach the LAN. A one-time import is no reason to change that, and this way Gate never sees the other password.
- The API gives the same answer with SQLite and MySQL. Tested with version 2.17.1 on SQLite.
- Nothing is stored between reading the file and choosing. The list goes through the browser, encrypted, without the custom Nginx configuration.
- Hosts are added switched off and with the WAF on, all or none, through `RoutingChange` with one audit entry (`hosts.imported`).
- A host or path with an access list is suggested as LAN only, so that it never becomes public unnoticed.
- Redirections become hosts that redirect. The scheme "auto" becomes https.
- The certificate suggestion keeps today's kind of challenge. LAN-only hosts get the DNS challenge.
- A path is taken over when its prefix is kept or removed. Regular expressions and other rewrites are listed for the user instead.

### Undoing a change

In the audit log, an Admin can put a host, access policy, sign-in service or firewall rule back to how it was before a change, also after it was deleted (`Features/Audit/RestoreVersion`).

- The version comes from the entry's `Before`, so a snapshot must have every stored setting. A test checks that. Settings that are newer than the entry get their default.
- It goes through `RoutingChange` like any other change: the same rules apply, and it gets an audit entry that can be undone too. If a policy or certificate it needs is gone, it is refused.
- The page first shows what will be different. Later changes to the same thing are undone with it.
- Certificates, issuers, users and settings are left out. The log never has their keys, and settings are one form.
- Entries from before snapshots had an `Id` can't be restored.

### Managing Traefik and CrowdSec from the UI

As much as possible is set in the UI. Four things stay in hand-written files, so that a mistake in the UI can't remove the UI: entry points, plugins, the config key and the admin page's own route.

**How settings reach the containers** (`Common/ServiceSettings`, `deploy/traefik/run.sh`, `deploy/crowdsec/run.sh`)

- Gate writes each version to a folder in a volume (`traefik-settings`, `crowdsec-settings`) that the container mounts read-only. The container reports back in a second volume that Gate mounts read-only. No Docker access is needed.
- A script in each container watches for a new version. It knows two actions, apply and restart, and never runs anything from a file.
- A version that doesn't work is undone and remembered, also after a restart of the container. Gate shows what happened.
- Gate has form fields, not a YAML editor. Only Admins get there (`manage-services`, `manage-firewall-rules`).
- An installation with an older `compose.yaml` keeps working. The pages say that these settings can't be used yet.

**Certificate issuers** (`Features/Issuers`)

- They replace `certificatesResolvers` in `traefik.yml`. Those listed under `Gate__CertResolvers` are taken over once, at the first start. Nothing changes until all of them are complete, so Traefik never loses one that a host uses. They keep their name and storage file, and so their certificates.
- Another CA gets another storage file. Traefik would otherwise keep using test certificates after a switch to real ones.
- DNS logins are encrypted with Data Protection and never shown again. Traefik gets them as files, read through `<NAME>_FILE`, so they are not in its environment. Someone who takes over Gate can change DNS with them.
- Traefik can use one login per DNS provider, so issuers share it.
- The providers are a fixed list. Each was checked against Traefik 3.7.23, and 3.8.3 has the same version of the DNS library (lego 5.10.3): it knows the name and reads these fields from files. Route 53 is missing, because that could not be confirmed for it.
- Traefik only reads issuers at startup, so a change restarts it: every site is away for a few seconds. `run.sh` does that inside the container.
- Traefik starts with almost any mistake in these settings, and only stops on broken YAML. Gate therefore checks the fields, and shows Traefik's own errors about certificates, with the secrets removed.

**Bans by hand** go through CrowdSec's API, with the origin of its command line (`cscli`), because CrowdSec doesn't report those to its community. Local addresses are refused.

**Custom firewall rules** (`Features/FirewallRules`)

- Up to four conditions that must all be met, for all hosts or some. When all its hosts are deleted, a rule stops working instead of applying everywhere.
- CrowdSec tests new rules first (`crowdsec -t`) and keeps the old ones if it refuses them.
- Loading them is a reload, which takes the firewall away for about 2.5 seconds (measured three times with 1.8.3). Hosts that block while CrowdSec is down refuse visitors for that long.
- CrowdSec bans a visitor who meets two different rules within a minute.
- A value can't contain `"` or `%{`, which have a meaning in the language CrowdSec translates rules to.

**Docker access.** Gate never gets the Docker socket: it is root on the host, and Gate is reached through the same Traefik that faces the internet. [Sockless Port](https://github.com/sockless-coding/sockless-port) already has that access. With a token for this one stack, Gate can show the containers and ask Port to update or restart them.

- Optional, through `deploy/compose.port.yaml`, which adds an outgoing network.
- The token is encrypted, and only sent to the address it was entered for.
- Port does the work, so it goes on while Gate itself is replaced.
- It updates images, not the files in `deploy/`. A release that changes both needs the steps in `README.md`.

### Data model

- **Host**: name, hostnames, backend URL or redirect, enabled, maintenance and its end, access policy, temporary access policy and its end, sign-in service, WAF on/off, firewall level, CrowdSec outage choice, limit per visitor, security headers, compression, certificate choice
- **HostRoute**: path, backend URL, strip prefix, optional access policy and limit of its own, no sign-in
- **Certificate**: name, DNS names, issuer, validity, chain, encrypted key
- **AccessPolicy**: public | allowed countries | blocked countries | LAN only; geo policies also have address ranges that are let in always or until a certain time
- **SignInService**: name, address, response headers
- **RuleException**: host, rule, path, description
- **RoutingSettings**: one row with the defaults for all hosts, and the certificate choice for Gate's own address
- **CertIssuer**: name, label, CA address, email, challenge, DNS provider, storage file
- **DnsAccount**: provider, encrypted login
- **FirewallRule**: name, on or off, conditions, hosts
- **PortConnection**: address and encrypted token of Sockless Port
- **User**: identity, role, enabled
- **TrafficBucket**: size, start, host, outcome, country, requests, bytes, response times in eight columns
- **VisitBucket**: size, start, host, page, referring site, browser or system, views
- **BlockedRequest**: time, host, outcome, client IP, country, method, path, firewall rule
- **LogPosition**: file and offset read so far
- **TrialMatch**: day, host, path, firewall rule, requests
- **TrialPosition**: last CrowdSec alert read
- **Alert**: what it is about, title, message, since when, when it was sent
- **AlertSettings**: webhook (encrypted), mail server and login, which kinds, days without a backup, weekly summary and when it was last due
- **LastBackup**: when the last backup was made, and its size
- **AuditEntry**: who changed what, when, before and after

Generate one geo middleware per distinct policy, not per host, so identical policies share an instance. The country lookup is one shared middleware in the file provider (`geo-enrich@file`); the generated ones only block (`mode: block`) and always follow it.

A geo policy can also let in public addresses whatever their country (`allowedIPBlocks`), up to 100 ranges. They skip only the country rule; the WAF and bans still apply. Local addresses are refused there, because they always pass. So are ranges wider than /8 (IPv6: /16), which would undo the policy. Viewers and Operators see how many ranges there are, not which.

### Config endpoint

`GET /traefik/config` returns the same structure as a Traefik file-provider config:

```json
{
  "http": {
    "routers": {
      "wiki": {
        "rule": "Host(`wiki.example.com`)",
        "service": "wiki",
        "entryPoints": ["websecure"],
        "middlewares": ["geo-enrich@file", "geo-allow-se", "waf@file", "secure-headers@file"],
        "tls": { "certResolver": "le" }
      }
    },
    "middlewares": {
      "geo-allow-se": { "plugin": { "geoblock": { "mode": "block", "allowedCountries": ["SE"] } } }
    },
    "services": {
      "wiki": { "loadBalancer": { "servers": [{ "url": "http://192.0.2.40:8080" }] } }
    }
  }
}
```

- Authenticate Traefik with a shared secret; the HTTP provider supports custom request headers.
- Tested: Traefik keeps its last good config while the app is down, but loses these routes if Traefik itself restarts during that time. Uploaded certificates survive both.
- With no hosts at all, the endpoint returns an error unless the audit log shows that a host was deleted. That tells "all removed on purpose" from a lost database.
- After a change, query `/api/http/routers/{name}@http` to confirm Traefik accepted it.

Validation before a config is served: unique hostnames, valid backend URLs, known middlewares, and at least one of WAF or LAN-only on every router.

### First milestone

1. Traefik + CrowdSec running from static files on ports 8080/8443, next to Nginx Proxy Manager.
2. The statistics spike described above, since it decides the log format.
3. Sign-in, roles and the deny-by-default policy.
4. Host CRUD with validation and an audit log.
5. The config endpoint, with one test host served end to end.
6. Status view: desired routes compared with what Traefik reports.

Steps 2 to 6 are done, apart from the open points of the spike. Step 1 ran with test hosts only.

Second milestone: statistics collection and overview, and a list of CrowdSec bans. Both are done. So is what came after that: managing Traefik and CrowdSec from the UI, redirects, limits per visitor, maintenance, sign-in before a site, undoing changes and alerts.

## Traefik and CrowdSec reference

The tested files are in `deploy/`: `traefik/traefik.example.yml`, `traefik/dynamic/` and `crowdsec/acquis.yaml`.

Collections: `crowdsecurity/traefik`, `crowdsecurity/appsec-virtual-patching`, `crowdsecurity/appsec-generic-rules`.

### Known traps

- **Geo `mode: block` does no lookup.** It only reads a country header set by an earlier middleware. Used alone with `banIfError: true`, it blocks everyone. It must follow `geo-enrich`.
- **The geo plugin only reads ranges in CIDR notation** and refuses its whole configuration over one bad entry. Gate turns single addresses into ranges and checks them before saving.
- **Traefik's file provider reads subdirectories but doesn't watch them.** That is why the certificate volume is the top directory and the hand-written files are in `static`. After editing those, run `docker compose kill -s HUP traefik`.
- **A router's own `tls` section replaces the entry point's.** Generated routers therefore always carry one.
- **The bouncer plugin shares state between all its instances.** Settings such as `updateMaxFailure` are taken from whichever instance starts first, so they must be the same in every WAF middleware.
- **Traefik polls less often while it gets errors.** The very first host can take up to a minute to appear.
- **`allowPrivate` defaults to false**, which blocks LAN clients.
- **Geo blocking and Let's Encrypt:** validation comes from several countries. The DNS challenge avoids that. The HTTP challenge is answered by Traefik itself on port 80, before any geo middleware, but a firewall with country rules in front would still break it.
- **Client IPs:** geo rules and bans are only right if Traefik sees the real client address. Any proxy in front needs trusted-IP settings.
- **OWASP CRS collections:** `crowdsecurity/appsec-crs` runs out of band but bans an IP after repeated violations. The Strict levels load the rule itself (`crowdsecurity/crs-4.31`) instead. In that version allowed methods are written as `|GET| |POST|`; another format refuses every request.
- **Traefik is case-sensitive about paths and ASP.NET Core is not.** A rule that keeps a path of Gate out needs `PathRegexp` with `(?i)`.
- **The session cookie is renewed on every request**, and ASP.NET Core marks such a response `no-store`. Static files therefore skip sign-in (`ShortCircuit`). Otherwise browsers load them again on every page, and the icons blink.
- **Private addresses are never banned** by CrowdSec's default whitelist. Test bans with public ones.
- **Nginx Proxy Manager's host list leaves out the certificate's details**, such as the DNS challenge, even when asked to expand it. The certificate list has them.
- **Traefik starts with a DNS provider that doesn't exist**, with missing tokens and with unknown settings. "It started" says little.
- **An ACME certificate for exactly one name wins over a wildcard**, also after nothing asks for it any more, because it stays in Traefik's storage file.
- **Reloading CrowdSec** takes its firewall away for about 2.5 seconds.
- **CrowdSec's image has no curl**, and its `wget` and `date` are BusyBox's.
- **What Traefik writes must be readable for Gate.** `run.sh` has a strict umask for its own files and relaxes it for Traefik; otherwise the statistics stop.
- **Nextcloud AIO** needs Traefik's address in `trusted_proxies`.

## Open

- Plain Docker Compose or Swarm (`docker stack deploy`)? The file above assumes Compose
- Which of the hosts can be LAN/VPN only
