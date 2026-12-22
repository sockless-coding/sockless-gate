# Development environment

`run.bat` in the root folder starts the complete stack from `deploy/` on this PC. You need Docker Desktop.

| Command | What it does |
|---|---|
| `run` | Builds the current code, starts everything and opens the browser |
| `run stop` | Stops, and keeps your data |
| `run reset` | Deletes all data, for an empty installation |
| `run sample` | Fills the statistics with made-up traffic, see below |
| `run logs gate` | Follows the log of one service: `gate`, `traefik`, `crowdsec` or `db` |

Gate is at `https://gate.dev.localhost:8444` if this PC trusts .NET's development certificate. If not, it is at `https://gate.localhost:8444`, the browser shows a warning, and pages can flicker while loading, because browsers don't cache files from a site with a certificate warning. To fix both, run `dotnet dev-certs https --trust` (needs the .NET SDK) and then `run` again.

After changing code, run `run` again. It listens on this PC only. Passwords are random and kept in `.local/dev`, which Git ignores.

## Things to try

Names that end in `.localhost` always lead to this PC, so you can make up hosts. If the script chose another port than 443 for sites, add it to the addresses below.

1. **A site:** add the host `test.localhost` with the backend `whoami`, and open `https://test.localhost`.
2. **The firewall:** open `https://test.localhost/.env`. It is refused, and shows up with its rule under **Blocked requests** after about 20 seconds.
3. **Trying Strict:** set the host to "Standard, trying Strict", open the address below and look at **See what Strict would refuse** on the host's page.
   **The Strict level and exceptions:** set the host to Strict and open `https://test.localhost/?q=<script>alert(1)</script>`. Then choose **Allow this** at the blocked request.
4. **A geo policy:** allow only Sweden on the host, and pretend to come from the United States:

   ```
   curl.exe -k -i -H "X-Real-Ip: 8.8.8.8" https://test.localhost
   ```

5. **A ban:** ask for two different exploits from a made-up address. It then appears under **Bans**, and gets status 429 within a minute:

   ```
   curl.exe -k -H "X-Forwarded-For: 198.51.100.7" https://test.localhost/.env https://test.localhost/.git/config
   ```

6. **A backend down:** add the host `gone.localhost` with the backend `http://192.0.2.1`. After a minute or two it appears under **Alerts**.
7. **CrowdSec down:** `docker stop sockless-gate-dev-crowdsec-1`, and `docker start` to bring it back.

Pretending to be another address only works here. A real installation ignores those headers.

## Sample statistics

`run sample` gives every host 30 days of made-up traffic, so the overview and blocked requests have something to show. It **replaces** all statistics in the dev environment. Run it again when the figures get old, or after changing hosts.

It needs hosts. For six at once, go to **Hosts**, **Import**, and choose `dev/sample-hosts.json`. They stay switched off, which doesn't matter for the statistics.

The traffic follows each host's policy. To see requests refused by country, give one host a geo policy before running it. Bans and the audit log are not filled.

## Tests

`dotnet test` in the root folder. It needs Docker, but not this environment.
