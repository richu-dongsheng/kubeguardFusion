[CmdletBinding()]
param(
    [ValidateSet('Start','Stop')][string]$Action = 'Start',
    [string]$ConfigPath,
    [switch]$NoBrowser
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$exe = Join-Path $root 'KubeGuardFusion.exe'
$state = Join-Path $root 'var/desktop'
$recordPath = Join-Path $state 'process.json'
$lock = $null
$started = $null
$id = ''

function Read-ManagedProcess($record) {
    if ($record.id -cnotmatch '^[a-f0-9]{32}$' -or $record.pid -notmatch '^\d+$' -or $record.started -notmatch '^\d+$') {
        throw 'Desktop state has invalid process metadata.'
    }
    $process = Get-Process -Id ([int]$record.pid) -ErrorAction SilentlyContinue
    if (-not $process) { return $null }
    if ($process.StartTime.ToUniversalTime().Ticks.ToString() -cne [string]$record.started) { return $null }
    if (-not [string]::Equals($process.Path, $exe, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Desktop state refers to a process with an unexpected executable path.'
    }
    return $process
}

function Request-Stop([Diagnostics.Process]$process, [string]$launchID) {
    [IO.File]::WriteAllText((Join-Path $state "$launchID.stop"), '')
    if (-not $process.WaitForExit(15000)) { throw 'Fusion did not exit within 15 seconds. Review its startup log.' }
}

function Read-LocalHttp([string]$uri) {
    $request = [Net.HttpWebRequest]::Create($uri)
    $request.Proxy = $null
    $request.AllowAutoRedirect = $false
    $request.Timeout = 1500
    $response = $request.GetResponse()
    try {
        $reader = [IO.StreamReader]::new($response.GetResponseStream())
        try { return @{ Type = $response.ContentType; Body = $reader.ReadToEnd() } }
        finally { $reader.Dispose() }
    } finally { $response.Dispose() }
}

try {
    [void][IO.Directory]::CreateDirectory($state)
    try { $lock = [IO.File]::Open((Join-Path $state 'lifecycle.lock'), 'OpenOrCreate', 'ReadWrite', 'None') }
    catch { throw 'Another Fusion start or stop operation is in progress.' }

    if (Test-Path -LiteralPath $recordPath -PathType Leaf) {
        $record = Get-Content -LiteralPath $recordPath -Raw | ConvertFrom-Json
        $process = Read-ManagedProcess $record
        if ($process) {
            if ($Action -eq 'Start') { throw "Fusion is already running (PID $($process.Id))." }
            Request-Stop $process $record.id
            Write-Host 'Fusion stopped.'
        }
        Remove-Item -LiteralPath $recordPath
        foreach ($extension in @('address','stop')) {
            $marker = Join-Path $state "$($record.id).$extension"
            if (Test-Path -LiteralPath $marker -PathType Leaf) { Remove-Item -LiteralPath $marker }
        }
        if ($Action -eq 'Stop') { exit 0 }
    } elseif ($Action -eq 'Stop') {
        Write-Host 'No managed Fusion process is running.'
        exit 0
    }

    foreach ($file in @($exe, (Join-Path $root 'web/dist/index.html'))) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Required delivery file missing: $([IO.Path]::GetFileName($file))." }
    }
    if (-not $ConfigPath) {
        $ConfigPath = Join-Path $root 'configs/local/app.yaml'
        if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
            $template = Join-Path $root 'configs/app.demo.yaml'
            [void][IO.Directory]::CreateDirectory((Split-Path -Parent $ConfigPath))
            [IO.File]::Copy($template, $ConfigPath, $false)
        }
    } elseif (-not [IO.Path]::IsPathRooted($ConfigPath)) {
        $ConfigPath = Join-Path $root $ConfigPath
    }
    $ConfigPath = (Resolve-Path -LiteralPath $ConfigPath).Path

    $id = [Guid]::NewGuid().ToString('N')
    $stdout = Join-Path $state "$id.stdout.log"
    $stderr = Join-Path $state "$id.stderr.log"
    $envValues = @{ KUBEGUARD_CONFIG = $ConfigPath; KGF_LAUNCH_DIR = $state; KGF_LAUNCH_ID = $id }
    $previous = @{}
    foreach ($name in $envValues.Keys) { $previous[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
    try {
        foreach ($name in $envValues.Keys) { [Environment]::SetEnvironmentVariable($name, $envValues[$name], 'Process') }
        $started = Start-Process -FilePath $exe -WorkingDirectory $root -WindowStyle Hidden -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    } finally {
        foreach ($name in $envValues.Keys) { [Environment]::SetEnvironmentVariable($name, $previous[$name], 'Process') }
    }
    $record = @{ pid = $started.Id; id = $id; started = $started.StartTime.ToUniversalTime().Ticks.ToString() }
    [IO.File]::WriteAllText($recordPath, ($record | ConvertTo-Json -Compress))

    $deadline = [DateTime]::UtcNow.AddSeconds(45)
    $addressPath = Join-Path $state "$id.address"
    $baseUrl = ''
    while ([DateTime]::UtcNow -lt $deadline) {
        if ($started.HasExited) {
            $started.WaitForExit()
            if (Select-String -LiteralPath $stderr -SimpleMatch 'cannot bind HTTP listener' -Quiet) {
                throw "Fusion could not bind the configured port. See $stderr"
            }
            throw "Fusion exited during startup. See $stderr"
        }
        if (Test-Path -LiteralPath $addressPath -PathType Leaf) {
            $candidate = [IO.File]::ReadAllText($addressPath)
            if ($candidate -cmatch '^http://(?:127\.0\.0\.1|\[::1\]):[0-9]+$') {
                try {
                    $health = (Read-LocalHttp "$candidate/health").Body | ConvertFrom-Json
                    $page = Read-LocalHttp "$candidate/"
                    if ($health.service -eq 'kubeguard-fusion' -and $health.status -eq 'ok' -and $health.persistence -eq 'AVAILABLE' -and $page.Type -like 'text/html*' -and -not $started.HasExited) {
                        $baseUrl = $candidate
                        break
                    }
                } catch { }
            }
        }
        Start-Sleep -Milliseconds 300
    }
    if (-not $baseUrl) { throw "Fusion did not become ready. See $stderr" }
    Write-Host "Fusion ready at $baseUrl. Log: $stderr"
    if (-not $NoBrowser) {
        try { Start-Process -FilePath $baseUrl }
        catch { Write-Warning 'Open the URL above in a browser.' }
    }
} catch {
    if ($started -and -not $started.HasExited) {
        try { Request-Stop $started $id } catch { Write-Warning $_.Exception.Message }
    }
    Write-Host $_.Exception.Message -ForegroundColor Red
    exit 1
} finally {
    if ($lock) { $lock.Dispose() }
}
