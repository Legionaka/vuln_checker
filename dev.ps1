param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("enrich-kev")]
    [string]$Command
)

switch ($Command) {
    "enrich-kev" { docker compose exec api python -m app.tasks.enrich_kev }
}

if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
