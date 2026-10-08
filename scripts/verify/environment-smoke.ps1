$ErrorActionPreference = "Stop"

Write-Host "=== KubeGuard Fusion Environment Smoke Check ==="

$commands = @(
    "git",
    "go",
    "node",
    "npm"
)

$failed = $false

foreach ($cmd in $commands) {
    if (Get-Command $cmd -ErrorAction SilentlyContinue) {
        Write-Host "[PASS] $cmd"
    } else {
        Write-Host "[FAIL] $cmd"
        $failed = $true
    }
}

Write-Host ""
Write-Host "Checking Go project..."

go test ./cmd/... ./internal/...

if ($LASTEXITCODE -ne 0) {
    Write-Host "[FAIL] go test ./cmd/... ./internal/..."
    $failed = $true
} else {
    Write-Host "[PASS] go test ./cmd/... ./internal/..."
}

Write-Host ""
Write-Host "Checking frontend..."

if (Test-Path "./web/package.json") {
    Write-Host "[PASS] web/package.json"
} else {
    Write-Host "[FAIL] web/package.json"
    $failed = $true
}

Write-Host ""

if ($failed) {
    Write-Host "Environment smoke check FAILED."
    exit 1
}

Write-Host "Environment smoke check PASSED."