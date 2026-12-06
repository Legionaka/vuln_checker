param(
    [ValidateSet("up", "down", "migrate", "test", "lint", "seed", "status", "logs", "enrich-kev", "reverify-all", "verify-consistency")]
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
}
