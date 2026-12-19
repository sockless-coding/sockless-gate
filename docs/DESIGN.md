# Sockless Gate: design

Status: first milestone built, except that it has not yet run next to Nginx Proxy Manager with real hosts. The files in `deploy/` have been run end to end with test certificates and backends, and replace the samples this document used to contain.

## Goal

A secure reverse proxy with automatic TLS for self-hosted systems, where WAF and country filtering are chosen per host, managed from a LAN-only app.

Out of scope: tunnels, user/identity management for the proxied apps, Kubernetes.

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
    Certificates/     upload, replace, delete and list; publishing to Traefik
    TraefikConfig/    GetConfig (polled by Traefik), generation, final check
    Users/            users and roles
    Auth/             setup, sign in, sign out, change password
    Audit/            audit log
    Settings/         general settings
    Statistics/       overview, blocked requests, collection from the access log
    Decisions/        list and lift bans
  Integrations/       Traefik API client, CrowdSec LAPI client, Active Directory client
  Domain/             entities and rules shared by slices
  Common/             database, options, sign-in, layout, RoutingChange
tests/Sockless.Gate.Tests/        the app alone, with a throwaway database
tests/Sockless.Gate.StackTests/   the whole installation from deploy/, run separately
```

One deployable project to start with.

### UI and database

- **Razor Pages.** Each page and its handler sit together in their slice. No client-side framework.
- **PostgreSQL.** Handles steady statistics writes next to config reads.

### Sign-in

- ASP.NET Core Identity with local accounts, cookie sessions, and lockout after failed attempts. Optional two-factor sign-in with an authenticator app (TOTP) and ten recovery codes.
- Two-factor sign-in is each user's own choice. Setting it up, turning it off and making new codes need the password. Wrong codes count towards the same lockout as wrong passwords.
- The authenticator key is encrypted with Data Protection and recovery codes are stored as hashes; Identity would store both as plain text. An Admin can turn it off for someone who lost their phone, and `README.md` has a command for when that is the only Admin.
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
| Add, edit and remove hosts | no | yes | yes |
| Assign existing policies to hosts | no | yes | yes |
| Create or change policies and WAF settings | no | no | yes |
| See and lift bans | no | yes | yes |
| See certificates and expiry | yes | yes | yes |
| Assign certificates to hosts | no | yes | yes |
| Upload, replace and delete certificates | no | no | yes |
| Switch off firewall rules for a host | no | no | yes |
| Change general settings | no | no | yes |
| Manage users and roles | no | no | yes |
| Read the audit log | no | no | yes |

- Use named authorization policies per capability, not role names scattered through endpoints.
- Deny by default with a fallback policy that requires authentication.
- Exceptions: sign-in, its second step and the return from the OpenID Connect provider (`/sign-in/external` and `/signin-oidc`), first setup, static files (styles, fonts, icons), the health check and `/traefik/config`, which uses its own shared secret.
- First run creates one Admin through a one-time setup step, which asks for the `GATE_SETUP_CODE` from `.env` and disappears once a user exists. No default password. The last Admin can't be removed.

### Certificates

Each host uses one of two kinds:

- **Automatic (ACME).** Traefik requests and renews them, so renewals don't depend on this app and DNS tokens stay out of it. Resolvers are part of Traefik's static config: define them in `traefik.yml`, list them under `Gate__CertResolvers`, and restart Traefik. A company CA that supports ACME is just another resolver. Resolvers with the DNS challenge can also request a wildcard.
- **Uploaded**, from a company CA or commercial provider. PFX/P12, or PEM/DER files with a separate key. The app checks that key and certificate belong together, orders the chain, drops the root and refuses certificates that are expired or don't cover the host.

The domains are at Loopia and Network Solutions. Loopia has an API that Traefik supports. Network Solutions is not among the supported providers, so its domains either use the HTTP challenge (`le-http`) or delegate `_acme-challenge` to a Loopia zone with a CNAME. Neither has been tried against the real providers yet.

How uploaded certificates reach Traefik:

1. The private key is stored in the database, encrypted with Data Protection. It is never shown, logged or audited.
2. A worker writes the certificates in use, and a `certificates.yml` that lists them, to the `certificates` volume. Traefik only accepts certificates from its file provider, so the config endpoint is not an option even apart from the rule about secrets.
3. Replacing a certificate writes new file names, so Traefik notices. It is served within seconds, without a restart.

Traefik picks certificates by server name across all hosts. An uploaded certificate that also covers an ACME host wins or competes there; the host page warns about it and shows what is really served.

### Firewall levels

Each host with the WAF on has a level. Operators choose it per host; Standard is the default.

| Level | Rules | CrowdSec port |
|---|---|---|
| Standard | Known exploits and a few generic rules. Does not stop generic SQL injection, scripting or path traversal | 7422 |
| Strict | Adds the OWASP Core Rule Set 4.31, blocking | 7423 |
| Strict for Nextcloud | Strict, with the OWASP project's exceptions for Nextcloud | 7424 |

- Every level is its own listener in `crowdsec/acquis.yaml` and its own middleware, times two for the outage choice. The app only picks a middleware name.
- Exception packages load into the OWASP rules for every listener. `gate-no-exceptions.yaml` switches them off for plain Strict. Adding one for another app means: install it, add it there, and add a level.
- Strict allows PUT, PATCH and DELETE, which the OWASP defaults refuse.
- A request the OWASP rules refuse doesn't count towards a ban when it submits content, because it may be a false alarm (`DISABLE_SCENARIOS` and `parsers/gate-refused.yaml`). Attacks in the address still lead to a ban through the access log.
- On a Strict host, exploit probes are reported as OWASP matches, so two of them don't ban the visitor as they do on Standard. They are refused all the same.
- Inspecting JSON on Strict takes about 3.5 seconds per MB (file uploads are fast). Bodies are therefore inspected up to 1 MB; a larger JSON body passes without its content being checked. Each listener inspects four requests at once, so a slow one doesn't hold up the rest.
- Requests with more than 10,000 values are refused on every level. CrowdSec's default is 1,000.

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
| Outside the LAN | No origin status, 403, and the router is LAN-only |

- The bouncer reports `ban` for both firewall blocks and bans. `remediationStatusCode: 429` applies to bans only, and that is what tells them apart.
- Visitors and backends can send these headers themselves. "No origin status" means the request never reached the backend, so one of our middlewares must have answered it.
- The country comes from `request_X-Ipcountry` (note the capitals), except on LAN-only routers, where no lookup overwrites what the visitor sent.

**Collection**

1. A worker reads new lines every 10 seconds and follows the log across rotation. It recognises a file by its first line.
2. Each request is added to a minute, an hour and a day total per host, outcome and country. There is no separate roll-up.
3. The totals and the read position are saved in one transaction, so a restart neither loses nor repeats anything.
4. Blocked requests are also stored one by one, at most 100 per host and minute, so an attack can't fill the database. The totals count all of them.
5. Pages read the totals, never the log. The tables have no foreign keys to hosts, so statistics can't hold up a routing change.

**Pages:** `/overview` for all hosts, `/overview/{host}` for one, `/blocked` for single requests. Each has requests and blocks over time, reasons, countries, errors and response times, for 24 hours, 7 days or 30 days. Charts have one series each in the accent colour: the theme's first two series colours look the same to colour-blind readers.

**Retention:** minutes 48 hours, hours 31 days, days 1 year, single blocked requests 14 days. Everything about a deleted host goes within the hour.

**Privacy:** client addresses are only in the blocked requests and only shown to Operators and Admins. The query string is dropped, because it can contain tokens. The access log itself holds every address, for at most two days.

**Log rotation:** `traefik/rotate.sh` runs inside Traefik's container, daily or at 100 MB, and keeps one old file. It tells Traefik to open a new file with `USR1`. A separate helper container was tried and didn't come back after Traefik restarted. If Gate is off for longer than one rotation, the requests of the missed file aren't counted.

### Bans and firewall rules

Gate has its own CrowdSec login (`gate`, password in `CROWDSEC_PASSWORD`). A bouncer key can only read current bans; the rule behind a refused request and lifting a ban need a login. The login can change any ban, so it is used only on the internal network. CrowdSec's image creates it from `AGENT_USERNAME` and `AGENT_PASSWORD` at every start; its own agent has a separate one. Without it, or while CrowdSec is down, the pages say so and everything else works.

- **Bans** (`/bans`, Operators and Admins): bans decided on this server, with reason and time left. The community blocklist is left out. Lifting a ban ends all bans of that address or range; Traefik follows within a minute. The audit log gets a shortened address, because it is kept for good.
- An empty value would make CrowdSec delete every ban, so only a valid address or range is passed on.
- **Rules:** the access log doesn't say which rule refused a request. A worker looks refused requests up in CrowdSec's alerts and matches them on address, host, method, path and time. Only the rule and the name of the field are stored. CrowdSec's own records also hold the matched content and the query string; those stay there.

### Import from Nginx Proxy Manager

`deploy/export-npm.sh` saves the answers of Nginx Proxy Manager's API to a file, and an Operator or Admin uploads it under `/hosts/import`.

- **A file, not a connection.** Gate's container is only on internal networks and can't reach the LAN. A one-time import is no reason to change that, and this way Gate never sees the other password.
- The API gives the same answer with SQLite and MySQL. Tested with version 2.17.1 on SQLite.
- Nothing is stored between reading the file and choosing. The list goes through the browser, encrypted, without the custom Nginx configuration.
- Hosts are added switched off and with the WAF on, all or none, through `RoutingChange` with one audit entry (`hosts.imported`).
- A host or path with an access list is suggested as LAN only, so that it never becomes public unnoticed.
- The certificate suggestion keeps today's kind of challenge. LAN-only hosts get the DNS challenge.
- A path is taken over when its prefix is kept or removed. Regular expressions and other rewrites are listed for the user instead.

### Managing Traefik and CrowdSec from the UI

Not built. Decided: as much as possible is set in the UI, including DNS tokens. The rest of this section is a proposal.

| Phase | In the UI | How |
|---|---|---|
| 1 | Let's Encrypt and other ACME resolvers: email, CA address, challenge, DNS provider and its tokens. Restarting Traefik | Files and a script in Traefik's container |
| 2 | Banning an address or range by hand, with a duration and reason | CrowdSec's API, with the login Gate has |
| 3 | Custom firewall rules. Reloading CrowdSec | Files and a script in CrowdSec's container |
| 4 | Versions, updates and container status | Sockless Port |

**How settings reach the containers**

- Gate writes to one volume per container (`traefik-settings`, `crowdsec-settings`), as it does for certificates. The container mounts it read-only and reports back through a second one that Gate can only read.
- A script in each container, like `rotate.sh`, watches for a new version. It knows a fixed list of actions (apply, restart) and never runs text from a file as a command.
- Gate has form fields, not a YAML editor. Entry points, plugins, the config key and the admin route stay in hand-written files, so a mistake in the UI can't remove the UI.
- Admin only, through a new capability, with an audit entry that never contains a token.

**ACME resolvers**

- They become rows in the database and replace `Gate__CertResolvers` and the `certificatesResolvers` part of `traefik.yml`. The existing ones are taken over once, with the same names and storage files, so no certificate is requested again.
- A resolver that a host uses can't be deleted.
- Tokens are encrypted with Data Protection and never shown again. They reach Traefik through its volume only, readable by root there. This replaces the earlier rule that DNS tokens stay out of Gate: someone who takes over Gate can then also change DNS. Use a token limited to the needed zone where the provider has those.
- DNS providers come from a fixed list with the fields each one needs, checked against the pinned Traefik version. Loopia first.

**Restart and rollback.** Traefik reads resolvers only at startup, so applying them interrupts every host briefly, Gate's own pages included. The page says so and asks first.

- Traefik 3.7.23 stops only on broken YAML. It starts with an unknown field, an unknown DNS provider, missing tokens, a missing challenge, or a storage file it can't open (tested). "It started" therefore proves little.
- So Gate checks the fields before writing. The script goes back to the last working version when Traefik doesn't answer in time, also after a restart of the container.
- Whether the tokens work only shows when a certificate is requested. Traefik's errors about certificates are shown next to the resolver, with tokens removed.

**Custom firewall rules.** `crowdsec -t` refuses broken YAML, unknown zones and match types, bad expressions and missing rules (tested with 1.8.3). The script runs it on a copy first and reloads only when it passes. Still to test: whether a reload interrupts inspection, because hosts set to block would then refuse visitors.

**Docker access.** Gate doesn't get the Docker socket, not even as an option: it is root on the host, and Gate is reached through the same Traefik that faces the internet. Phases 1 to 3 don't need it. [Sockless Port](https://github.com/sockless-coding/sockless-port) already has that access and does updates, so Gate asks Port for the rest. Port has no API for this yet and would need:

- Tokens that belong to one stack, with a short list of actions: status, update, restart
- Audit entries for what Gate asked for

Port stays optional, with its address and token set in the UI. Gate's container is on internal networks only, so reaching Port takes an extra compose file, as with OpenID Connect. Until then a link to the stack in Port is enough.

### Data model

- **Host**: name, hostnames, backend URL, enabled, access policy, WAF on/off, firewall level, CrowdSec outage choice, security headers, compression, certificate choice
- **HostRoute**: path, backend URL, strip prefix, optional access policy of its own
- **Certificate**: name, DNS names, issuer, validity, chain, encrypted key
- **AccessPolicy**: public | allowed countries | blocked countries | LAN only; geo policies also have address ranges that are always let in
- **RuleException**: host, rule, path, description
- **RoutingSettings**: one row with the defaults for all hosts
- **User**: identity, role, enabled
- **TrafficBucket**: size, start, host, outcome, country, requests, bytes, response times in eight columns
- **BlockedRequest**: time, host, outcome, client IP, country, method, path, firewall rule
- **LogPosition**: file and offset read so far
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

Second milestone: statistics collection and overview, and a list of CrowdSec bans. Both are done. Editing WAF rules comes after that.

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
- **Private addresses are never banned** by CrowdSec's default whitelist. Test bans with public ones.
- **Nginx Proxy Manager's host list leaves out the certificate's details**, such as the DNS challenge, even when asked to expand it. The certificate list has them.
- **Nextcloud AIO** needs Traefik's address in `trusted_proxies`.

## Open

- Plain Docker Compose or Swarm (`docker stack deploy`)? The file above assumes Compose
- The proposal under "Managing Traefik and CrowdSec from the UI": the order of the phases, and Docker access through Sockless Port only
- Which of the hosts can be LAN/VPN only
