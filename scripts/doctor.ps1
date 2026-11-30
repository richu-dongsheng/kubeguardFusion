[CmdletBinding()]
param(
    [string]$ConfigPath,
    [switch]$CheckCluster,
    [string]$Namespace,
    [string]$Deployment
)

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if (-not (Get-Command go -ErrorAction SilentlyContinue)) { throw 'Go is required to run the read-only doctor.' }
if (($Namespace -and -not $Deployment) -or ($Deployment -and -not $Namespace)) { throw 'Pass both -Namespace and -Deployment for workload permission checks.' }
if (($Namespace -or $Deployment) -and -not $CheckCluster) { throw 'Workload checks require -CheckCluster.' }

$proxyNames = @('HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY')
$oldProxy = @{}
foreach ($name in $proxyNames) { $oldProxy[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }

try {
    $sources = @{}
    foreach ($name in $proxyNames) {
        $current = [Environment]::GetEnvironmentVariable($name, 'Process')
        if ($null -eq $current) {
            $userValue = [Environment]::GetEnvironmentVariable($name, 'User')
            if (-not [string]::IsNullOrWhiteSpace($userValue)) {
                [Environment]::SetEnvironmentVariable($name, $userValue, 'Process')
                $sources[$name] = 'User'
            }
        } else { $sources[$name] = 'Process' }
    }
    $active = -not [string]::IsNullOrWhiteSpace($env:HTTP_PROXY) -or -not [string]::IsNullOrWhiteSpace($env:HTTPS_PROXY) -or -not [string]::IsNullOrWhiteSpace($env:http_proxy) -or -not [string]::IsNullOrWhiteSpace($env:https_proxy)
    if ($active) { Write-Host "Proxy: enabled (source: $(@($sources.Values | Sort-Object -Unique) -join ', ')); values are not displayed." }
    else { Write-Host 'Proxy: disabled in this process.' }

    Push-Location $repoRoot
    try {
        $goArgs = @('run', './cmd/doctor')
        if (-not [string]::IsNullOrWhiteSpace($ConfigPath)) {
            $candidate = $ConfigPath
            if (-not [IO.Path]::IsPathRooted($candidate)) { $candidate = Join-Path $repoRoot $candidate }
            if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { throw 'The requested Fusion configuration file does not exist.' }
            $goArgs += @('-config', (Resolve-Path -LiteralPath $candidate).Path)
        }
        if ($CheckCluster) { $goArgs += '-check-cluster' }
        if ($Namespace) { $goArgs += @('-namespace', $Namespace, '-deployment', $Deployment) }
        & go @goArgs
        exit $LASTEXITCODE
    } finally { Pop-Location }
} finally {
    foreach ($name in $proxyNames) { [Environment]::SetEnvironmentVariable($name, $oldProxy[$name], 'Process') }
}
