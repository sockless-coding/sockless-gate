# Runs the deployment from deploy/ on this PC, for trying things out by hand.
#
#   run            build and start, then open the browser
#   run stop       stop; everything is kept for next time
#   run reset      stop and delete all data, to start over with an empty installation
#   run logs       follow the logs (add a name for one service: run logs gate)
#
# It differs from a real installation only in dev/compose.dev.yaml and the settings written to .local/dev: it listens on
# this PC only, and gets its certificates from a test authority.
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

    # Everything else is made from the real files every time, so it follows changes in deploy/.
    Write-Text (Join-Path $local 'bouncer_key') (Get-Setting 'CROWDSEC_BOUNCER_KEY')
    Write-Text (Join-Path $local 'dynamic\gate.yml') (Read-Text 'deploy\traefik\dynamic\gate.yml')

    # Docker's own network counts as LAN, and a test may claim another address (see dev/README.md).
    $middlewares = Read-Text 'deploy\traefik\dynamic\middlewares.yml'
    $middlewares = Edit-Text $middlewares '"10.0.0.0/8"]' '"10.0.0.0/8", "172.16.0.0/12"]'
    $middlewares = Edit-Text $middlewares '          updateMaxFailure: -1' "          updateMaxFailure: -1`n          forwardedHeadersTrustedIPs: [`"172.16.0.0/12`"]"
    Write-Text (Join-Path $local 'dynamic\middlewares.yml') $middlewares

    $traefik = Read-Text 'deploy\traefik\traefik.example.yml'
    $traefik = Edit-Text $traefik '<TRAEFIK_CONFIG_KEY from .env>' (Get-Setting 'TRAEFIK_CONFIG_KEY')
    $traefik = Edit-Text $traefik '    asDefault: true' "    asDefault: true`n    forwardedHeaders: { insecure: true }"
    $authority = "`n      caServer: https://pebble:14000/dir`n      caCertificates: [/pebble-root.pem]"
    $traefik = Edit-Text $traefik '      dnsChallenge: { provider: loopia }' "      tlsChallenge: {}$authority"
    $traefik = Edit-Text $traefik "/acme/acme-http.json" "/acme/acme-http.json$authority"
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
        Invoke-Docker @compose up -d --build

        $port = Get-Setting 'HTTPS_PORT'
        $suffix = if ($port -eq '443') { '' } else { ":$port" }
        Write-Host 'Waiting for Sockless Gate...'
        $ready = $false
        for ($i = 0; $i -lt 90 -and -not $ready; $i++) {
            & { $ErrorActionPreference = 'Continue'; docker @compose exec -T traefik wget -q -O /dev/null http://gate:8080/sign-in *> $null }
            $ready = $LASTEXITCODE -eq 0
            if (-not $ready) { Start-Sleep 1 }
        }
        if (-not $ready) { Fail 'Sockless Gate does not answer. Look at the log with: run logs gate' }

        Write-Host ''
        Write-Host "  Sockless Gate   https://gate.localhost$suffix" -ForegroundColor Green
        Write-Host "  Setup code      $(Get-Setting 'GATE_SETUP_CODE')   (asked for once)"
        Write-Host "  Try a site      add a host such as test.localhost with the backend: whoami"
        Write-Host "                  then open https://test.localhost$suffix"
        Write-Host ''
        Write-Host '  Your browser warns about the certificate, because it comes from a test authority.'
        Write-Host '  Stop with: run stop     Start over with: run reset     More: dev\README.md'
        if (-not $env:NO_BROWSER) { Start-Process "https://gate.localhost$suffix" }
    }
    'stop' { if (Test-Path $envFile) { Invoke-Docker @compose stop } ; Write-Host 'Stopped. Everything is kept for next time.' }
    'reset' {
        if (Test-Path $envFile) { Invoke-Docker @compose down -v }
        if (Test-Path $local) { Remove-Item -Recurse -Force $local }
        Write-Host 'All data of the dev environment was deleted.'
    }
    'logs' {
        if (-not (Test-Path $envFile)) { Fail 'The dev environment has not been started yet.' }
        if ($Service) { Invoke-Docker @compose logs -f --tail 100 $Service } else { Invoke-Docker @compose logs -f --tail 30 }
    }
    default { Fail "Unknown option '$Command'. Use: run, run stop, run reset or run logs" }
}
