# Sockless Gate

Self-hosted control plane, written in C# on .NET 11 and ASP.NET Core, for Traefik and CrowdSec. It manages routes, geo policy and WAF policy for a small set of exposed hosts (about 11 today), replacing Nginx Proxy Manager. Licence: MIT.

Read the full design before making architectural changes: @docs/DESIGN.md

When continuing earlier work, read `docs/STATUS.md` first: what is done, what is not proven yet and what comes next. Update it at the end of a session.

## Design document

Lives in its own repository: `sockless-guidelines`, directory `F:\github\temp-repos\sockless-guidelines`. This app uses the Workshop variant and the web-app surface guide. `wwwroot/css/workshop.css` is a copy of its tokens.

It must be followed. Read it before any UI work. If it isn't reachable, or the placeholders above aren't filled in, stop and ask instead of inventing a style. If it conflicts with `docs/DESIGN.md`, point out the conflict and ask.

## Rules that must not be broken

- Sockless Gate is never in the request path. Traefik serves traffic and only polls this app for config.
- The Traefik config endpoint returns the complete config every time. A missing route is a deleted route.
- If config can't be loaded or fails validation, return an HTTP error. Never return an empty or partial config.
- Reject any route that has neither the WAF nor the LAN-only middleware.
- Never expose the UI, management API or config endpoint to the internet.
- Never put secrets (CrowdSec keys, DNS tokens) in the config endpoint's response, in logs or in Git.
- Every endpoint requires an authenticated user with a suitable role unless it is explicitly listed as an exception in the design. Enforce this on the server, not only in the UI.
- Statistics must never affect traffic or config. If collection fails, routing carries on.
- The project is MIT. Don't copy code from GPL projects such as chr0nzz/traefik-manager.

## Code structure: vertical slices

- One folder per feature under `Features/`, one sub-folder or file per use case. Each slice holds its own endpoint, request/response types, validation, handler and authorization.
- Slices don't call each other. Share through the domain model, the database or an explicit event.
- Don't add horizontal layers (`Services/`, `Repositories/`, `Managers/`). Move code to `Common/` only when several slices really need it.
- Traefik, CrowdSec and Active Directory clients live in `Integrations/`.
- Each slice has tests, including one for a user without the required role.

## Stack

- Razor Pages, rooted at `Features/`. Server-rendered pages and forms, which also work without script. htmx (`hx-boost` in `_Layout.cshtml`) loads them without a full page load; no other client-side framework, and no inline script or style (the CSP blocks them). Scripts go in the layout, not in a page: htmx doesn't run scripts in the content it puts in.
- PostgreSQL through EF Core. Migrations are checked in.
- ASP.NET Core Identity for local accounts, and optionally an OpenID Connect provider and Active Directory. Keep sign-in separate from authorization: the rest only looks at the role.
- Everything ships as containers through `deploy/compose.yaml`. The app must run as a non-root user and must not need the Docker socket.

## How changes to routing work

- Hosts, routes, policies, certificates, issuers, sign-in services and firewall rules are only changed through `Common/RoutingChange`. It locks, applies the change to the whole `RoutingState`, validates it and writes the audit entry in the same transaction.
- Rules that must always hold go in `Domain/RoutingState.Validate`. The config endpoint runs them again on every poll.
- Private keys reach Traefik only through the files written by `Features/Certificates/PublishCertificates`.

- Settings that Traefik or CrowdSec only read from files go through `Common/ServiceSettings` to `deploy/traefik/run.sh` and `deploy/crowdsec/run.sh`. The scripts must never run or source anything Gate writes.

## Working conventions

- Use example domains and addresses in code, tests and docs. Real hostnames and IPs stay out of the repo.
- Verify Traefik, plugin and CrowdSec option names against the docs for the pinned version. Don't guess them.
- Items marked "Proposed" or "Open" in the design are not settled. Ask before building on an open one.

## Commands

- Build: `dotnet build`
- Test: `dotnet test` (needs Docker; starts a throwaway PostgreSQL)
- Check the whole stack: `dotnet test --project tests/Sockless.Gate.StackTests` (minutes; run it after changing `deploy/`)
- New migration: `dotnet tool restore`, then `dotnet ef migrations add <Name> -o Common/Migrations` in `src/Sockless.Gate`
- Image: `docker build -f deploy/Dockerfile .`
- Try it by hand: `run.bat` starts the complete stack on this PC, see `dev/README.md`
- Run a real installation: see `README.md`
