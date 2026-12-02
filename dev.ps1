param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("enrich-kev", "reverify-all", "verify-consistency")]
    [string]$Command
)

switch ($Command) {
    "enrich-kev" { docker compose exec api python -m app.tasks.enrich_kev }
    "reverify-all" { docker compose exec api python -m app.tasks.reverify_all --batch-size 500 }
    "verify-consistency" { docker compose exec api python -m app.tasks.verify_consistency }
}

if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
