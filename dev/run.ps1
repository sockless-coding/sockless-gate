# Runs the deployment from deploy/ on this PC, for trying things out by hand.
#
#   run            build and start, then open the browser
#   run stop       stop; everything is kept for next time
#   run reset      stop and delete all data, to start over with an empty installation
#   run sample     fill the statistics of all hosts with made-up traffic
#   run logs       follow the logs (add a name for one service: run logs gate)
#
# It differs from a real installation only in dev/compose.dev.yaml and the settings written to .local/dev: it listens on
# this PC only, and gets its certificates from a test authority. Gate's own pages use .NET's development certificate when
# this PC trusts it.
param([string]$Command = 'start', [string]$Service)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$local = Join-Path $root '.local\dev'
$envFile = Join-Path $local '.env'
$compose = @('compose', '-p', 'sockless-gate-dev', '--env-file', $envFile,
    '-f', (Join-Path $root 'deploy\compose.yaml'), '-f', (Join-Path $root 'dev\compose.dev.yaml'))

function Fail($message) { Write-Host $message -ForegroundColor Red; exit 1 }

# Windows PowerShell would add a byte order mark, which these files must not have.
function Write-Text($path, $text) { [IO.File]::WriteAllText($path, $text.Replace("`r`n", "`n"), (New-Object Text.UTF8Encoding $false)) }
function Read-Text($path) { [IO.File]::ReadAllText((Join-Path $root $path)) }

function Edit-Text($text, $old, $new) {
    if (-not $text.Contains($old)) { Fail "dev\run.ps1 no longer matches the files in deploy: '$old' was not found." }
    $text.Replace($old, $new)
}

function New-Secret {
    $bytes = New-Object byte[] 24
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    $random.GetBytes($bytes)
    $random.Dispose()
    -join ($bytes | ForEach-Object { $_.ToString('x2') })
}

function Test-PortFree($port) {
    $listener = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Loopback), $port
    try { $listener.Start(); $true } catch { $false } finally { $listener.Stop() }
}

function Get-Setting($name) { (Select-String -Path $envFile -Pattern "^$name=(.*)$").Matches[0].Groups[1].Value }

# Browsers don't cache files from a site with a certificate warning, so every page would load its styles and fonts again
# and flicker. .NET's development certificate avoids that: it covers *.dev.localhost. It is only used when it is already
# trusted, because trusting it changes Windows' settings.
function Export-TrustedCertificate($path) {
    Remove-Item -Force -ErrorAction SilentlyContinue "$path.pem", "$path.key"
    if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) { return $false }
    $ErrorActionPreference = 'Continue'
    & dotnet dev-certs https --check --trust *> $null
    if ($LASTEXITCODE -ne 0) { return $false }
    & dotnet dev-certs https --export-path "$path.pem" --format Pem --no-password *> $null
    $LASTEXITCODE -eq 0 -and (Test-Path "$path.pem") -and (Test-Path "$path.key")
}

function Initialize-Settings {
    New-Item -ItemType Directory -Force (Join-Path $local 'dynamic') | Out-Null

    # Passwords and ports are chosen once, because the database keeps the password it was created with.
    if (-not (Test-Path $envFile)) {
        $https = @(443, 8443, 9443) | Where-Object { Test-PortFree $_ } | Select-Object -First 1
        $http = @(80, 8088, 9080) | Where-Object { Test-PortFree $_ } | Select-Object -First 1
        if (-not $https -or -not $http) { Fail 'No free port was found. Stop whatever uses ports 443, 8443 and 9443.' }
        Write-Text $envFile @"
GATE_HOSTNAME=gate.localhost
HTTP_PORT=$http
HTTPS_PORT=$https
DB_PASSWORD=$(New-Secret)
TRAEFIK_CONFIG_KEY=$(New-Secret)
CROWDSEC_BOUNCER_KEY=$(New-Secret)
CROWDSEC_PASSWORD=$(New-Secret)
GATE_SETUP_CODE=$(New-Secret)
"@
    }

    # Gate's own pages have a port of their own. Added here as well for settings made before that.
    if (-not (Select-String -Quiet -Path $envFile -Pattern '^GATE_PORT=')) {
        $gatePort = @(8444, 8445, 9444) | Where-Object { Test-PortFree $_ } | Select-Object -First 1
        if (-not $gatePort) { Fail 'No free port was found. Stop whatever uses ports 8444, 8445 and 9444.' }
        Write-Text $envFile ([IO.File]::ReadAllText($envFile).TrimEnd() + "`nGATE_ADDRESS=127.0.0.1`nGATE_PORT=$gatePort`n")
    }

    # Two names, because Traefik would keep preferring a certificate that the test authority once issued for the same one.
    $script:trusted = Export-TrustedCertificate (Join-Path $local 'dynamic\dev')
    $hostname = if ($script:trusted) { 'gate.dev.localhost' } else { 'gate.localhost' }
    Write-Text $envFile ([IO.File]::ReadAllText($envFile) -replace '(?m)^GATE_HOSTNAME=.*$', "GATE_HOSTNAME=$hostname")

    # Everything else is made from the real files every time, so it follows changes in deploy/.
    Write-Text (Join-Path $local 'bouncer_key') (Get-Setting 'CROWDSEC_BOUNCER_KEY')
    $gate = Read-Text 'deploy\traefik\dynamic\gate.yml'
    if ($script:trusted) {
        $gate = Edit-Text $gate 'tls: { certResolver: le }' 'tls: {}'
        $gate += "`ntls:`n  certificates:`n    - { certFile: /etc/traefik/dynamic/static/dev.pem, keyFile: /etc/traefik/dynamic/static/dev.key }`n"
    }
    Write-Text (Join-Path $local 'dynamic\gate.yml') $gate

    # Docker's own network counts as LAN, and a test may claim another address (see dev/README.md).
    $middlewares = Read-Text 'deploy\traefik\dynamic\middlewares.yml'
    $middlewares = Edit-Text $middlewares '"10.0.0.0/8"]' '"10.0.0.0/8", "172.16.0.0/12"]'
    $middlewares = Edit-Text $middlewares '          updateMaxFailure: -1' "          updateMaxFailure: -1`n          forwardedHeadersTrustedIPs: [`"172.16.0.0/12`"]"
    Write-Text (Join-Path $local 'dynamic\middlewares.yml') $middlewares

    $traefik = Read-Text 'deploy\traefik\traefik.example.yml'
    $traefik = Edit-Text $traefik '<TRAEFIK_CONFIG_KEY from .env>' (Get-Setting 'TRAEFIK_CONFIG_KEY')
    $traefik = Edit-Text $traefik '    asDefault: true' "    asDefault: true`n    forwardedHeaders: { insecure: true }"
    # As in an installation from before Gate managed certificate issuers, so there is something to take over.
    $authority = 'email: you@example.com, caServer: "https://pebble:14000/dir", caCertificates: [/pebble-root.pem]'
    $traefik = Edit-Text $traefik 'experimental:' (@"
certificatesResolvers:
  le:
    acme: { $authority, storage: /acme/acme.json, tlsChallenge: {} }
  le-http:
    acme: { $authority, storage: /acme/acme-http.json, httpChallenge: { entryPoint: web } }

experimental:
"@)
    Write-Text (Join-Path $local 'traefik.yml') $traefik
}

# Docker writes progress to the error stream, which Windows PowerShell would treat as a failure.
function Invoke-Docker {
    $ErrorActionPreference = 'Continue'
    & docker @args
    if ($LASTEXITCODE -ne 0) { Fail "docker $($args[0]) failed, see above." }
}

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Fail 'Docker was not found. Install Docker Desktop first.' }
& { $ErrorActionPreference = 'Continue'; docker info *> $null }
if ($LASTEXITCODE -ne 0) { Fail 'Docker is not running. Start Docker Desktop, wait until it is ready, and try again.' }

switch ($Command) {
    'start' {
        Initialize-Settings
        Write-Host 'Building and starting. The first time takes a few minutes.'
        # Traefik doesn't watch these files. This reloads them if it is already running.
        & { $ErrorActionPreference = 'Continue'; docker @compose kill -s HUP traefik *> $null }
        Invoke-Docker @compose up -d --build

        $port = Get-Setting 'HTTPS_PORT'
        $suffix = if ($port -eq '443') { '' } else { ":$port" }
        $gateUrl = "https://$(Get-Setting 'GATE_HOSTNAME'):$(Get-Setting 'GATE_PORT')"
        Write-Host 'Waiting for Sockless Gate...'
        $ready = $false
        for ($i = 0; $i -lt 90 -and -not $ready; $i++) {
            & { $ErrorActionPreference = 'Continue'; docker @compose exec -T traefik wget -q -O /dev/null http://gate:8080/sign-in *> $null }
            $ready = $LASTEXITCODE -eq 0
            if (-not $ready) { Start-Sleep 1 }
        }
        if (-not $ready) { Fail 'Sockless Gate does not answer. Look at the log with: run logs gate' }

        Write-Host ''
        Write-Host "  Sockless Gate   $gateUrl" -ForegroundColor Green
        Write-Host "  Setup code      $(Get-Setting 'GATE_SETUP_CODE')   (asked for once)"
        Write-Host "  Try a site      add a host such as test.localhost with the backend: whoami"
        Write-Host "                  then open https://test.localhost$suffix"
        Write-Host ''
        if ($script:trusted) {
            Write-Host '  Your browser warns about the certificates of the sites you add, because they come from a test authority.'
        } else {
            Write-Host '  Your browser warns about the certificate, because it comes from a test authority. Pages can flicker because of'
            Write-Host '  that. To avoid both for Gate itself: dotnet dev-certs https --trust, and then run again.'
        }
        Write-Host '  Stop with: run stop     Start over with: run reset     More: dev\README.md'
        if (-not $env:NO_BROWSER) { Start-Process $gateUrl }
    }
    'stop' { if (Test-Path $envFile) { Invoke-Docker @compose stop } ; Write-Host 'Stopped. Everything is kept for next time.' }
    'reset' {
        if (Test-Path $envFile) { Invoke-Docker @compose down -v }
        if (Test-Path $local) { Remove-Item -Recurse -Force $local }
        Write-Host 'All data of the dev environment was deleted.'
    }
    'sample' {
        if (-not (Test-Path $envFile)) { Fail 'The dev environment has not been started yet.' }
        # Piped, because Windows PowerShell drops the double quotes from arguments.
        $hosts = & { $ErrorActionPreference = 'Continue'; 'SELECT count(*) FROM "Hosts"' | docker @compose exec -T db psql -U gate -d gate -tA -v ON_ERROR_STOP=1 2>$null }
        if ($LASTEXITCODE -ne 0) { Fail 'The database does not answer. Start the dev environment first with: run' }
        if ([int]$hosts -eq 0) { Fail 'There are no hosts yet. Import dev\sample-hosts.json under Hosts, Import, or add one by hand. Then try again.' }
        & {
            $ErrorActionPreference = 'Continue'
            [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'sample-statistics.sql')) | docker @compose exec -T db psql -q -U gate -d gate -v ON_ERROR_STOP=1 | Out-Null
        }
        if ($LASTEXITCODE -ne 0) { Fail 'The sample data could not be added, see above.' }
        Write-Host "Replaced the statistics with 30 days of made-up traffic for $hosts host(s)."
    }
    'logs' {
        if (-not (Test-Path $envFile)) { Fail 'The dev environment has not been started yet.' }
        if ($Service) { Invoke-Docker @compose logs -f --tail 100 $Service } else { Invoke-Docker @compose logs -f --tail 30 }
    }
    default { Fail "Unknown option '$Command'. Use: run, run stop, run reset, run sample or run logs" }
}
