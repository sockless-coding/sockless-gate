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
- Local accounts come first. Active Directory and OpenID Connect are nice to have, later.
- Everything is deployed as a Docker stack.
- Traffic and block statistics are collected and shown in an easy overview.
- The UI follows a separate design document in its own repository (reference in `CLAUDE.md`).
- Name: Sockless Gate. Repo: `sockless-gate`. Licence: MIT.
- It replaces an existing Nginx Proxy Manager install with about 11 hosts.
- The UI is built with Razor Pages.
- Certificates are either automatic (ACME, by Traefik) or uploaded. See Certificates.
- The roles below, including certificate permissions.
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
    Hosts/            create, update, delete, list and get hosts; path routes; status
    Policies/         access (geo) policies
    Certificates/     upload, replace, delete and list; publishing to Traefik
    TraefikConfig/    GetConfig (polled by Traefik), generation, final check
    Users/            users and roles
    Auth/             setup, sign in, sign out, change password
    Audit/            audit log
    Settings/         general settings
    Statistics/       later
    Decisions/        later
  Integrations/       Traefik API client, later CrowdSec LAPI client
  Domain/             entities and rules shared by slices
  Common/             database, options, sign-in, layout, RoutingChange
tests/Sockless.Gate.Tests/
```

One deployable project to start with.

### UI and database

- **Razor Pages.** Each page and its handler sit together in their slice. No client-side framework.
- **PostgreSQL.** Handles steady statistics writes next to config reads.

### Sign-in

- ASP.NET Core Identity with local accounts, cookie sessions, and lockout after failed attempts. Optional TOTP is not built yet.
- Roles are stored locally. Later, OIDC claims or AD groups map onto the same roles, so authorization code doesn't change.
- At least one local Admin always remains, so an AD or OIDC outage can't lock everyone out.

### Deployment

See `deploy/compose.yaml` and the steps in `README.md`. Image and plugin versions are pinned.

- Only Traefik publishes ports. The UI is reached through a file-provider route with `lan-only` and TLS, so it doesn't depend on the config it generates.
- If Traefik is down, the UI is unreachable. Recovery is by editing the file-provider config on the host; document this.
- `/traefik/config` must not be reachable through that UI route: exclude the path in the router rule as well as requiring the shared secret.
- Persist the Data Protection keys (`gate-keys`), otherwise every redeploy signs everyone out and uploaded private keys can no longer be read.
- The app only answers to its own hostname (`AllowedHosts`), so a generated route can never expose it. Its own containers are also refused as backends.
- The app retries while the database starts. Until it has read valid config, the config endpoint returns an error, never an empty result.
- Traefik's static file isn't templated, so the config key is written in `traefik.yml` itself. Commit `traefik.example.yml`; keep the real file, `.env` and `secrets/` out of Git.
- Back up `db`, `acme`, `gate-keys` and the `deploy` folder.

### Roles

| Action | Viewer | Operator | Admin |
|---|---|---|---|
| See hosts, status and statistics | yes | yes | yes |
| See client IPs in blocked requests | no | yes | yes |
| Add, edit and remove hosts | no | yes | yes |
| Assign existing policies to hosts | no | yes | yes |
| Create or change policies and WAF settings | no | no | yes |
| Add or remove CrowdSec decisions | no | yes | yes |
| See certificates and expiry | yes | yes | yes |
| Assign certificates to hosts | no | yes | yes |
| Upload, replace and delete certificates | no | no | yes |
| Change general settings | no | no | yes |
| Manage users and roles | no | no | yes |
| Read the audit log | no | no | yes |

- Use named authorization policies per capability, not role names scattered through endpoints.
- Deny by default with a fallback policy that requires authentication.
- Exceptions: sign-in, first setup, static files (styles, fonts, icons), the health check and `/traefik/config`, which uses its own shared secret.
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

### When CrowdSec is down

A host with the WAF on either blocks visitors or keeps serving without inspection. Admins set the default under Settings; Operators can override it per host. Path routes follow their host.

- Each firewall level has two middlewares in the file provider, such as `waf@file` and `waf-serve-on-outage@file`. They differ only in `crowdsecAppsecUnreachableBlock`.
- Both count as the WAF in the rule that every route needs the WAF or LAN-only.
- Both use `updateMaxFailure: -1`, so the ban list in Traefik's memory stays in use when it can't be refreshed. A restart of Traefik during the outage loses it.
- If only the ban list API fails while inspection still works, hosts stay up in both cases.
- If CrowdSec hangs instead of stopping, each request waits for the plugin's timeout (10 seconds) before the choice applies.

### Statistics

**Sources**

- Traffic: Traefik's JSON access log (router, status, duration, bytes, client, time).
- Geo blocks and country: the geoblock plugin writes its decision (for example `block:blocked_country`) to a request header of our choosing, which the access log can keep.
- WAF and IP bans: the bouncer can report what it did (`ban`, `captcha` and so on) in a response header.
- Detail on why CrowdSec acted: alerts and decisions from the LAPI.

A 403 alone doesn't count as a block, because the backend may have sent it.

```yaml
# traefik.yml: replaces the simple accessLog line
accessLog:
  filePath: /var/log/traefik/access.log
  format: json
  fields:
    headers:
      defaultMode: drop
      names:
        X-Geoblock-Decision: keep
        X-IPCountry: keep
        X-Gate-Remediation: keep
```

```yaml
# add to the geoblock middlewares
logStatusDetailHeader: X-Geoblock-Decision
countryHeader: X-IPCountry
# add to the waf middleware
remediationHeadersCustomName: X-Gate-Remediation
```

For country figures on hosts without geo rules, add a geoblock middleware with `mode: enrich`. It tags requests and never blocks.

**Pipeline**

1. A background worker tails the log, remembers its position and copes with rotation.
2. It aggregates per minute, host, outcome and country. Outcomes: allowed, geo-blocked, WAF-blocked, banned IP, backend error.
3. Minute figures roll up to hours and days. Only blocked requests are stored individually.
4. Reads come from the aggregates, never from raw logs.

**Overview page:** requests and blocks over time, share blocked by reason, top hosts, top blocked countries and IPs, error rate and latency per host, with a 24 h / 7 d / 30 d switch. Clicking a host opens its details.

**Retention (suggested):** minutes 48 hours, hours 30 days, days 1 year, individual blocked requests 14 days.

**Care needed**

- Client IPs are personal data. Keep them briefly and limit who can see them.
- Don't store query strings; they can contain tokens.
- Treat all logged values as hostile input: encode them in the UI.
- Clients can send these headers themselves. Trust them only on routers where our middleware sets them.
- Traefik doesn't rotate its access log. Something must rotate it and send Traefik `USR1`.

**Spike results so far:** the keys in the JSON log are `request_X-Geoblock-Decision`, `request_X-Ipcountry` (note the changed capitals) and `downstream_X-Gate-Remediation`. They are present for blocked requests. A country outside an allow list is logged as `block:default_allow`, not `block:blocked_country`. A WAF block is logged as `ban`.

**Still to test:** that WAF blocks can be told from IP bans; and that CrowdSec's Traefik parser still reads the log in this format.

### Data model

- **Host**: name, hostnames, backend URL, enabled, access policy, WAF on/off, firewall level, CrowdSec outage choice, security headers, compression, certificate choice
- **HostRoute**: path, backend URL, strip prefix, optional access policy of its own
- **Certificate**: name, DNS names, issuer, validity, chain, encrypted key
- **AccessPolicy**: public | allowed countries | blocked countries | LAN only
- **RoutingSettings**: one row with the defaults for all hosts
- **User**: identity, role, enabled
- **TrafficBucket**: time, resolution, host, outcome, country, requests, bytes, latency
- **BlockedRequest**: time, host, reason, client IP, country, method, path
- **AuditEntry**: who changed what, when, before and after

Generate one geo middleware per distinct policy, not per host, so identical policies share an instance. The country lookup is one shared middleware in the file provider (`geo-enrich@file`); the generated ones only block (`mode: block`) and always follow it.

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

Second milestone: statistics collection and overview, and a read-only list of CrowdSec decisions. Editing WAF rules comes after that.

## Traefik and CrowdSec reference

The tested files are in `deploy/`: `traefik/traefik.example.yml`, `traefik/dynamic/` and `crowdsec/acquis.yaml`.

Collections: `crowdsecurity/traefik`, `crowdsecurity/appsec-virtual-patching`, `crowdsecurity/appsec-generic-rules`.

### Known traps

- **Geo `mode: block` does no lookup.** It only reads a country header set by an earlier middleware. Used alone with `banIfError: true`, it blocks everyone. It must follow `geo-enrich`.
- **Traefik's file provider reads subdirectories but doesn't watch them.** That is why the certificate volume is the top directory and the hand-written files are in `static`. After editing those, run `docker compose kill -s HUP traefik`.
- **A router's own `tls` section replaces the entry point's.** Generated routers therefore always carry one.
- **The bouncer plugin shares state between all its instances.** Settings such as `updateMaxFailure` are taken from whichever instance starts first, so they must be the same in every WAF middleware.
- **Traefik polls less often while it gets errors.** The very first host can take up to a minute to appear.
- **`allowPrivate` defaults to false**, which blocks LAN clients.
- **Geo blocking and Let's Encrypt:** validation comes from several countries. The DNS challenge avoids that. The HTTP challenge is answered by Traefik itself on port 80, before any geo middleware, but a firewall with country rules in front would still break it.
- **Client IPs:** geo rules and bans are only right if Traefik sees the real client address. Any proxy in front needs trusted-IP settings.
- **OWASP CRS collections:** `crowdsecurity/appsec-crs` runs out of band but bans an IP after repeated violations. The Strict levels load the rule itself (`crowdsecurity/crs-4.31`) instead. In that version allowed methods are written as `|GET| |POST|`; another format refuses every request.
- **Private addresses are never banned** by CrowdSec's default whitelist. Test bans with public ones.
- **Nextcloud AIO** needs Traefik's address in `trusted_proxies`.

## Open

- Plain Docker Compose or Swarm (`docker stack deploy`)? The file above assumes Compose
- Whether the proposed retention times are right
- Who rotates the access log: a small logrotate sidecar is the likely answer
- Whether the non-root app user can read the log volume (check in the spike)
- How to apply custom WAF rules from the UI: CrowdSec reads rules from files and needs a reload, so the app needs a safe way to write and reload without full Docker socket access
- LAPI credentials: a bouncer key can read decisions; adding or removing them needs machine credentials (verify)
- Which of the hosts can be LAN/VPN only
