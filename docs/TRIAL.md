# Trial checklist

From a first installation next to Nginx Proxy Manager (NPM) to the switch. NPM keeps serving every site until part 5, and going back takes about a minute.

Ports 80 and 443 can only lead to one proxy, so hosts can't move one by one. Instead you try Sockless Gate on port 8443 with a spare hostname, prepare all hosts, and then switch them together.

The examples use `example.com` and the server address `192.0.2.10`. Run the commands in `deploy/` on the server. Stop at the first step that fails: nothing before part 5 affects your sites.

## 1. Install

- [ ] Choose two hostnames in a domain at Loopia: one for the admin page (`gate.example.com`) and one for the trial (`trial.example.com`).
- [ ] Point `gate.example.com` to `192.0.2.10` in your local DNS, and `trial.example.com` to your public address in the public DNS. If `trial` also gets an IPv6 address, test both.
- [ ] Follow **Install** in the [README](../README.md#install), with these differences in `.env`:

  ```
  HTTP_PORT=8080
  HTTPS_PORT=8443
  ```

  The admin page has port 8444 (`GATE_PORT`). If something on the server already uses one of the three, choose another and use that number in all steps below.
- [ ] `docker compose ps` shows `traefik`, `crowdsec`, `gate` and `db` running. `prepare` has exited, as it should.
- [ ] Open `https://gate.example.com:8444` and create the first administrator. Keep this local account for good.
- [ ] The browser shows a Let's Encrypt certificate within a few minutes. That proves the DNS challenge at Loopia.

  If not: `docker compose logs traefik | grep -i acme`. Let's Encrypt allows 5 failed attempts per hostname and hour, so fix the cause before you try again. Then run `docker compose restart traefik`.

## 2. Sign-in and backup

- [ ] Turn on two-factor sign-in with your phone, save the recovery codes, sign out and sign in with a code.
- [ ] Optional: set up [Active Directory](../README.md#sign-in-with-active-directory).
  - [ ] Someone in the admin group can sign in and open **Users**.
  - [ ] Someone in none of the groups is told that they don't have access.
  - [ ] The local administrator still works.
- [ ] Try the backup while nothing depends on it:
  - [ ] `./backup.sh` ends with "Saved".
  - [ ] Add a host with a made-up name, then run `./restore.sh backups/<file>`.
  - [ ] The made-up host is gone, and you can sign in as before.

- [ ] Optional: set up [alerts](../README.md#alerts). The test message arrives.

## 3. One site from outside

- [ ] In your router, forward the outside port 8443 to port 8443 on `192.0.2.10`. Leave 80 and 443 alone, and never forward 8444.
- [ ] Add the host `trial.example.com` with the backend of an unimportant site, the policy **Public** and the certificate **Let's Encrypt**.
- [ ] Open `https://trial.example.com:8443` on a phone **with Wi-Fi off**. The site appears, without a certificate warning.
- [ ] **The most important check:** within a minute, the visit is in the overview under your own country, not "Local network".

  If it says "Local network", Traefik doesn't see visitors' real addresses, so geo rules and bans can't work. The usual cause is a router or another proxy that replaces the address. Don't continue before this is solved.
- [ ] Open `https://trial.example.com:8443/.env` on the phone. It is refused, and is in **Blocked requests** with its rule and the phone's public address. Don't try other attacks, or the phone is banned. If that happens, lift the ban under **Bans**.
- [ ] Open `https://gate.example.com:8444` and `https://<your public address>:8444` on the phone. Neither may connect. `https://gate.example.com:8443` must not show the admin page either.
- [ ] Make a policy that only allows a country you are not in, and give it to the trial host. The phone is refused within a few seconds. Then set it back to **Public**.

## 4. Prepare all hosts

- [ ] `sh export-npm.sh http://<address of NPM>:81`, import the file under **Hosts > Import**, and delete it afterwards.
- [ ] Write down everything the import page could not take over: streams, wildcard names, custom Nginx configuration. Solve what you need before part 5, because NPM stops serving it then.
- [ ] For each host, check:
  - [ ] **Who can reach it.** Hosts with an access list in NPM became LAN only.
  - [ ] **Backend.** Container names need a Docker network in common with Traefik. An address and port always works.
  - [ ] **Certificate.** For a domain at Network Solutions, either leave `le-http` and keep the host switched off until part 5, or add the CNAME from the [README](../README.md#certificate-issuers) and use `le`.
- [ ] Turn on the hosts that use `le`, and wait until **Served now** on each host's page shows Let's Encrypt. Visitors still go to NPM.
- [ ] Try each one from a computer at home before anyone else does. Add a line to its hosts file (`C:\Windows\System32\drivers\etc\hosts` or `/etc/hosts`) and open `https://app.example.com:8443`:

  ```
  192.0.2.10  app.example.com
  ```

  Sign in, save something and upload a file. Some sites send you to the address without `:8443`, which is NPM again. Those can only be tried fully after the switch.
- [ ] Remove the lines from the hosts file.
- [ ] For sites that should get the Strict level, choose **Standard, trying Strict** now. Nextcloud gets **Standard, trying Strict for Nextcloud**. Nobody is refused because of it.
- [ ] Nextcloud: add the address it sees Traefik come from to `trusted_proxies`. Try a large upload, sharing, a calendar and the phone app.
- [ ] If the firewall refuses normal use, choose **Allow this** at the request under **Blocked requests**, or set the host to Standard.

## 5. Switch

Choose a quiet time, and have this page open on something that doesn't depend on your server.

- [ ] Run `./backup.sh`.
- [ ] Switch:

  **NPM runs on the same server:** stop it with `docker compose stop` in its own folder. Then set `HTTP_PORT=80` and `HTTPS_PORT=443` in Gate's `.env` and run `docker compose up -d`.

  **NPM runs on another server:** in the router, send outside port 80 to port 8080 and outside port 443 to port 8443 on Gate's server. If your local DNS points sites to NPM's server, Gate has to use ports 80 and 443 on its own server, as above, and the local names have to point there.
- [ ] Turn on the hosts with `le-http`. Each needs up to a few minutes for its certificate, and shows a warning until then.
- [ ] Remove the forwarding of port 8443, unless you still use it for port 443.
- [ ] Open every site from home, and from a phone with Wi-Fi off.
- [ ] `http://app.example.com` leads to `https://app.example.com`.

### Going back

Nothing in NPM has changed, so you can go back at any time:

- **Same server:** set `HTTP_PORT=8080` and `HTTPS_PORT=8443` in Gate's `.env`, run `docker compose up -d`, and then `docker compose start` in NPM's folder.
- **Another server:** point the router, and the local DNS if you changed it, back to NPM.

If only one site has a problem, you don't have to go back for all. Try the Standard level or an exception first.

## 6. The first weeks

- [ ] Look at **Overview** and **Blocked requests** daily at first. Refused requests from people you know are false alarms.
- [ ] After a week or so, open **See what Strict would refuse** for each host that tries it. Make exceptions for normal use, then switch.
- [ ] Run `backup.sh` every night with cron, and copy the files to another machine. The next day, **Alerts** shows the time of the last backup.
- [ ] Keep NPM installed but stopped for a month. Its own certificates are not renewed while it is stopped, so going back gets harder after two to three months.
- [ ] When every site has worked on HTTPS for a while, raise `stsSeconds` in `traefik/dynamic/middlewares.yml` to `31536000`. Browsers then refuse plain HTTP for a year, so do this last.
- [ ] Remove NPM.

## Afterwards

Cross off what worked under "Not proven yet" in [STATUS.md](STATUS.md). For anything that failed, note the step, the time and the output of `docker compose logs --since 10m gate traefik crowdsec`. The logs contain hostnames and addresses, so keep them out of Git.
