param(
    [ValidateSet("up", "down", "migrate", "test", "lint", "seed", "status", "logs", "enrich-kev", "reverify-all", "verify-consistency", "ingest-live-radar-smoke", "ingest-live-abusech-smoke", "live-demo-on", "live-demo-off")]
    [string]$Task = "up",
    [switch]$AllowFixtureSeed
)

$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

function Invoke-Compose {
    param([Parameter(Mandatory = $true)][string[]]$Arguments)

    & docker compose @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "docker compose $($Arguments -join ' ') failed with exit code $LASTEXITCODE."
    }
}

function Set-LiveDemo {
    param([Parameter(Mandatory = $true)][bool]$Enabled)

    $envPath = Join-Path $PSScriptRoot ".env"
    $examplePath = Join-Path $PSScriptRoot ".env.example"
    if (-not (Test-Path -LiteralPath $envPath)) {
        Copy-Item -LiteralPath $examplePath -Destination $envPath
    }

    $value = if ($Enabled) { "true" } else { "false" }
    $updated = [System.Collections.Generic.List[string]]::new()
    $found = $false
    foreach ($line in [System.IO.File]::ReadAllLines($envPath)) {
        if ($line.StartsWith("LIVE_DEMO=")) {
            $updated.Add("LIVE_DEMO=$value")
            $found = $true
        } else {
            $updated.Add($line)
        }
    }
    if (-not $found) { $updated.Add("LIVE_DEMO=$value") }
    $encoding = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllLines($envPath, $updated, $encoding)
    $mode = if ($Enabled) { "enabled" } else { "disabled" }
    Write-Output "LIVE_DEMO $mode; .env values were not displayed."
}

switch ($Task) {
    "up"      { Invoke-Compose @("up", "-d", "--build") }
    "down"    { Invoke-Compose @("down") }
    "migrate" { Invoke-Compose @("exec", "-T", "api", "alembic", "upgrade", "head") }
    "test"    { Invoke-Compose @("exec", "-T", "api", "pytest", "-q") }
    "lint" {
        Invoke-Compose @("exec", "-T", "api", "ruff", "check", "app", "tests")
        Invoke-Compose @("exec", "-T", "api", "mypy", "app")
    }
    "seed"    {
        if (-not $AllowFixtureSeed) {
            throw "Fixture seeding is blocked. Pass -AllowFixtureSeed to confirm this database is disposable."
        }
        Invoke-Compose @("exec", "-T", "api", "python", "-m", "app.seed", "--allow-fixtures")
    }
    "status"  { Invoke-Compose @("ps") }
    "logs"    { Invoke-Compose @("logs", "-f", "api", "worker", "beat", "frontend") }
    "enrich-kev" { Invoke-Compose @("exec", "-T", "api", "python", "-m", "app.tasks.enrich_kev") }
    "reverify-all" { Invoke-Compose @("exec", "-T", "api", "python", "-m", "app.tasks.reverify_all", "--batch-size", "500") }
    "verify-consistency" { Invoke-Compose @("exec", "-T", "api", "python", "-m", "app.tasks.verify_consistency") }
    "live-demo-on" {
        Set-LiveDemo -Enabled $true
        Invoke-Compose @("up", "-d", "--force-recreate", "api", "worker", "beat", "frontend")
        Invoke-Compose @("exec", "-T", "api", "python", "-m", "app.tasks.live_demo", "--write")
    }
    "ingest-live-radar-smoke" {
        Invoke-Compose @("exec", "-T", "api", "python", "-m", "app.ingestion.radar_smoke")
    }
    "ingest-live-abusech-smoke" {
        Invoke-Compose @("exec", "-T", "api", "python", "-m", "app.ingestion.abusech_smoke")
    }
    "live-demo-off" {
        Set-LiveDemo -Enabled $false
        Invoke-Compose @("run", "--rm", "api", "python", "-m", "app.tasks.live_demo", "--clear")
        Invoke-Compose @("up", "-d", "--force-recreate", "api", "worker", "beat", "frontend")
    }
}
