$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$exe = Join-Path $root 'KubeGuardFusion.exe'
$distIndex = Join-Path $root 'web/dist/index.html'
$template = Join-Path $root 'configs/app.demo.yaml'
$configDir = Join-Path $root 'configs/local'
$configPath = Join-Path $configDir 'app.yaml'
$serverProcess = $null

function Get-ConfigScalar {
    param([string[]]$Lines, [string]$Section, [string]$Key)
    $currentSection = ''
    foreach ($line in $Lines) {
        if ($line -match '^([A-Za-z0-9_-]+):\s*(?:#.*)?$') {
            $currentSection = $Matches[1]
            continue
        }
        if ($currentSection -eq $Section -and $line -match '^\s+([A-Za-z0-9_-]+):\s*(.*?)\s*$' -and $Matches[1] -eq $Key) {
            return (($Matches[2] -replace '\s+#.*$', '').Trim().Trim('"').Trim("'"))
        }
    }
    return ''
}

function Resolve-ConfiguredCommand {
    param([string]$Command)
    if ([string]::IsNullOrWhiteSpace($Command)) { return $null }
    if ([IO.Path]::IsPathRooted($Command) -or $Command.Contains('/') -or $Command.Contains('\')) {
        if ([IO.Path]::IsPathRooted($Command)) { return (Test-Path -LiteralPath $Command -PathType Leaf) }
        return (Test-Path -LiteralPath (Join-Path (Split-Path -Parent $configPath) $Command) -PathType Leaf)
    }
    return [bool](Get-Command $Command -ErrorAction SilentlyContinue)
}

function Test-CosignRepositories {
    param([string[]]$Lines)
    $inQ1 = $false
    $inList = $false
    foreach ($line in $Lines) {
        if ($line -match '^([A-Za-z0-9_-]+):\s*(?:#.*)?$') {
            $inQ1 = $Matches[1] -eq 'q1'
            $inList = $false
            continue
        }
        if (-not $inQ1) { continue }
        if ($line -match '^\s+cosign_trusted_image_repositories:\s*(.*?)\s*$') {
            $value = ($Matches[1] -replace '\s+#.*$', '').Trim()
            if ($value -match '^\[[^\]]+\]$') { return $true }
            $inList = $true
            continue
        }
        if ($inList -and $line -match '^\s+-\s*\S+') { return $true }
        if ($inList -and $line -match '^\s+[A-Za-z0-9_-]+:') { $inList = $false }
    }
    return $false
}

function Get-LocalResponse {
    param([string]$Uri)
    $request = [Net.HttpWebRequest]::Create($Uri)
    $request.Proxy = $null
    $request.Timeout = 2500
    $response = $request.GetResponse()
    try {
        $reader = [IO.StreamReader]::new($response.GetResponseStream())
        try {
            return [pscustomobject]@{ ContentType = $response.ContentType; Content = $reader.ReadToEnd() }
        } finally { $reader.Dispose() }
    } finally { $response.Dispose() }
}

try {
    foreach ($required in @($exe, $distIndex, $template)) {
        if (-not (Test-Path -LiteralPath $required -PathType Leaf)) { throw "Required delivery file is missing: $([IO.Path]::GetFileName($required))" }
    }

    if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
        New-Item -ItemType Directory -Force -Path $configDir | Out-Null
        Copy-Item -LiteralPath $template -Destination $configPath
        Write-Host 'Created configs/local/app.yaml from the safe demo template.'
    } else {
        Write-Host 'Using existing configs/local/app.yaml; it was not overwritten.'
    }

    $configLines = Get-Content -LiteralPath $configPath -Encoding utf8
    $hostValue = Get-ConfigScalar $configLines 'server' 'host'
    $portValue = Get-ConfigScalar $configLines 'server' 'port'
    $port = 0
    if ($hostValue -ne '127.0.0.1') { throw 'server.host must be exactly 127.0.0.1 for the local demo launcher.' }
    if (-not [int]::TryParse($portValue, [ref]$port) -or $port -lt 1 -or $port -gt 65535) { throw 'server.port must be an integer from 1 to 65535.' }

    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $port)
    try { $listener.Start() } catch { throw "Loopback port $port is occupied. Stop its owner yourself; this launcher never terminates other processes." }
    finally { $listener.Stop() }

    $trivy = Get-ConfigScalar $configLines 'q1' 'trivy_executable'
    if ([string]::IsNullOrWhiteSpace($trivy)) {
        Write-Host 'Q1: disabled by configuration; no image scan or DB readiness is claimed.'
    } elseif (Resolve-ConfiguredCommand $trivy) {
        Write-Host 'Q1: configured Trivy executable is present; DB readiness will be read from /health.'
    } else {
        Write-Warning 'Q1: configured Trivy executable is unavailable; Q1 scan coverage will remain incomplete.'
    }

    $python = Get-ConfigScalar $configLines 'q2' 'python_executable'
    $engine = Get-ConfigScalar $configLines 'q2' 'engine_dir'
    if ([string]::IsNullOrWhiteSpace($python)) {
        Write-Host 'Q2: disabled by configuration; no Python scan is claimed.'
    } else {
        $enginePath = if ([IO.Path]::IsPathRooted($engine)) { $engine } else { Join-Path (Split-Path -Parent $configPath) $engine }
        if ((Resolve-ConfiguredCommand $python) -and (Test-Path -LiteralPath $enginePath -PathType Container)) {
            Write-Host 'Q2: Python command and engine directory are present; Python package imports are checked when scanning.'
        } else {
            Write-Warning 'Q2: configured Python or KubeGuard-Lite engine is unavailable; Q2 scan coverage will remain incomplete.'
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($trivy)) {
        $cosign = Get-ConfigScalar $configLines 'q1' 'cosign_executable'
        $keyPath = Get-ConfigScalar $configLines 'q1' 'cosign_public_key_path'
        $identity = Get-ConfigScalar $configLines 'q1' 'certificate_identity'
        $issuer = Get-ConfigScalar $configLines 'q1' 'oidc_issuer'
        $keyExists = $false
        if (-not [string]::IsNullOrWhiteSpace($keyPath)) {
            $resolvedKey = if ([IO.Path]::IsPathRooted($keyPath)) { $keyPath } else { Join-Path (Split-Path -Parent $configPath) $keyPath }
            $keyExists = Test-Path -LiteralPath $resolvedKey -PathType Leaf
        }
        $hasTrust = $keyExists -or (-not [string]::IsNullOrWhiteSpace($identity) -and -not [string]::IsNullOrWhiteSpace($issuer))
        $hasRepositories = Test-CosignRepositories $configLines
        if ((Resolve-ConfiguredCommand $cosign) -and $hasTrust -and $hasRepositories) {
            Write-Host 'Cosign: executable and scoped trust configuration are present; signature checks still occur during Q1 scanning.'
        } else {
            Write-Warning 'Cosign: verification is not fully configured; signature coverage remains incomplete.'
        }
    }

    Write-Host 'Starting the loopback-only Fusion server; waiting up to 60 seconds for /health and the real frontend.'
    $env:KUBEGUARD_CONFIG = $configPath
    $serverProcess = Start-Process -FilePath $exe -WorkingDirectory $root -PassThru -NoNewWindow
    $baseUrl = "http://127.0.0.1:$port"
    $ready = $false
    $health = $null
    $deadline = [DateTime]::UtcNow.AddSeconds(60)
    while ([DateTime]::UtcNow -lt $deadline) {
        $serverProcess.Refresh()
        if ($serverProcess.HasExited) { throw "Fusion exited during startup with code $($serverProcess.ExitCode)." }
        try {
            $healthResponse = Get-LocalResponse "$baseUrl/health"
            $pageResponse = Get-LocalResponse "$baseUrl/"
            $health = $healthResponse.Content | ConvertFrom-Json
            if ($health.service -eq 'kubeguard-fusion' -and $health.status -eq 'ok' -and $pageResponse.ContentType -like 'text/html*' -and $pageResponse.Content -match '<html') {
                $ready = $true
                break
            }
        } catch { }
        Start-Sleep -Seconds 1
    }

    if (-not $ready) {
        Write-Host 'STARTUP FAILED: Fusion did not return its expected health response and frontend; the browser was not opened.' -ForegroundColor Red
        Write-Host 'The Fusion process is still running. Press Ctrl+C in this window to request normal shutdown; this launcher will remain visible.'
        $serverProcess.WaitForExit()
        $serverProcess.Refresh()
        if ($serverProcess.ExitCode -ne 0) { exit $serverProcess.ExitCode }
        exit 1
    }

    Write-Host "Fusion health: persistence=$($health.persistence); read_plane=$($health.read_plane); analysis=$($health.analysis); agent=$($health.agent)."
    if (-not $health.read_plane_configured) { Write-Warning 'No Kubernetes read-only kubeconfig is configured; Workload discovery and live analysis are unavailable.' }
    if ($health.trivy_db_maintenance) {
        Write-Host "Trivy DB: state=$($health.trivy_db_maintenance.state); diagnostic=$($health.trivy_db_maintenance.diagnostic_code)."
    }
    try { Start-Process -FilePath $baseUrl } catch { Write-Warning 'The server is ready, but the default browser could not be opened automatically.' }
    Write-Host "Frontend ready at $baseUrl. Press Ctrl+C in this window to stop Fusion normally."
    $serverProcess.WaitForExit()
    $serverProcess.Refresh()
    if ($serverProcess.ExitCode -ne 0) { exit $serverProcess.ExitCode }
} catch {
    Write-Host "STARTUP FAILED: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
