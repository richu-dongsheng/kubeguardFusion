[CmdletBinding()]
param(
    [ValidateSet('Backend', 'Frontend')]
    [string]$Service = 'Backend',
    [string]$ConfigPath
)

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$proxyNames = @('HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY')
$oldProxy = @{}
$oldConfig = [Environment]::GetEnvironmentVariable('KUBEGUARD_CONFIG', 'Process')
$oldApiTarget = [Environment]::GetEnvironmentVariable('KUBEGUARD_API_TARGET', 'Process')

foreach ($name in $proxyNames) {
    $oldProxy[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}

function Import-UserProxyWhenProcessUnset {
    $sources = @{}
    foreach ($name in $proxyNames) {
        $current = [Environment]::GetEnvironmentVariable($name, 'Process')
        if ($null -eq $current) {
            $userValue = [Environment]::GetEnvironmentVariable($name, 'User')
            if (-not [string]::IsNullOrWhiteSpace($userValue)) {
                [Environment]::SetEnvironmentVariable($name, $userValue, 'Process')
                $sources[$name] = 'User'
            }
        } else {
            $sources[$name] = 'Process'
        }
    }

    $active = -not [string]::IsNullOrWhiteSpace($env:HTTP_PROXY) -or -not [string]::IsNullOrWhiteSpace($env:HTTPS_PROXY) -or -not [string]::IsNullOrWhiteSpace($env:http_proxy) -or -not [string]::IsNullOrWhiteSpace($env:https_proxy)
    if ($active) {
        $used = @($sources.Values | Sort-Object -Unique) -join ', '
        Write-Host "Proxy: enabled (source: $used); proxy values are not displayed."
    } else {
        Write-Host 'Proxy: disabled in this process.'
    }
}

try {
    Import-UserProxyWhenProcessUnset

    if (-not (Test-Path (Join-Path $repoRoot 'go.mod'))) {
        throw 'Go module file is missing from the repository root.'
    }
    if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
        throw 'Go is required to start the backend and run the local doctor.'
    }

    $effectiveConfig = ''
    if (-not [string]::IsNullOrWhiteSpace($ConfigPath)) {
        $candidate = $ConfigPath
        if (-not [IO.Path]::IsPathRooted($candidate)) { $candidate = Join-Path $repoRoot $candidate }
        if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { throw 'The requested Fusion configuration file does not exist.' }
        $effectiveConfig = (Resolve-Path -LiteralPath $candidate).Path
    } elseif (-not [string]::IsNullOrWhiteSpace($oldConfig)) {
        $candidate = $oldConfig
        if (-not [IO.Path]::IsPathRooted($candidate)) { $candidate = Join-Path $repoRoot $candidate }
        if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { throw 'KUBEGUARD_CONFIG points to a missing file.' }
        $effectiveConfig = (Resolve-Path -LiteralPath $candidate).Path
    } else {
        $localConfig = Join-Path $repoRoot 'configs/local/app.yaml'
        if (Test-Path -LiteralPath $localConfig -PathType Leaf) { $effectiveConfig = (Resolve-Path -LiteralPath $localConfig).Path }
    }

    Push-Location $repoRoot
    try {
        $doctorArgs = @('run', './cmd/doctor')
        if ($effectiveConfig) { $doctorArgs += @('-config', $effectiveConfig) }
        & go @doctorArgs
        if ($LASTEXITCODE -ne 0) { throw 'Preflight failed; resolve FAIL items before starting.' }

        if ($Service -eq 'Backend') {
            if ($effectiveConfig) { $env:KUBEGUARD_CONFIG = $effectiveConfig } else { Remove-Item Env:KUBEGUARD_CONFIG -ErrorAction SilentlyContinue }
            Write-Host 'Starting the Go API in the foreground. Press Ctrl+C to stop it.'
            & go run ./cmd/server
            exit $LASTEXITCODE
        }

        if (-not (Get-Command node -ErrorAction SilentlyContinue) -or -not (Get-Command npm -ErrorAction SilentlyContinue)) {
            throw 'Node.js and npm are required to start the frontend.'
        }
        if (-not (Test-Path -LiteralPath (Join-Path $repoRoot 'web/node_modules/vite/bin/vite.js'))) {
            throw 'Frontend dependencies are missing. From web/, run npm ci after reviewing the lockfile and network policy.'
        }
        if ([string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable('KUBEGUARD_API_TARGET', 'Process'))) {
            $env:KUBEGUARD_API_TARGET = 'http://127.0.0.1:8080'
            Write-Host 'Vite API target: default local backend (port 8080).'
        } else {
            Write-Host 'Vite API target: process configuration is active; value is not displayed.'
        }
        Push-Location (Join-Path $repoRoot 'web')
        try {
            Write-Host 'Starting Vite on 127.0.0.1:5173 in the foreground. Press Ctrl+C to stop it.'
            & npm run dev -- --host 127.0.0.1 --strictPort
            exit $LASTEXITCODE
        } finally {
            Pop-Location
        }
    } finally {
        Pop-Location
    }
} finally {
    foreach ($name in $proxyNames) {
        [Environment]::SetEnvironmentVariable($name, $oldProxy[$name], 'Process')
    }
    [Environment]::SetEnvironmentVariable('KUBEGUARD_CONFIG', $oldConfig, 'Process')
    [Environment]::SetEnvironmentVariable('KUBEGUARD_API_TARGET', $oldApiTarget, 'Process')
}
