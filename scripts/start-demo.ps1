[CmdletBinding()]
param(
    [ValidateSet('Start','Stop')][string]$Action = 'Start',
    [string]$ConfigPath,
    [switch]$Live,
    [switch]$NoBrowser
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$exe = Join-Path $root 'KubeGuardFusion.exe'
$state = Join-Path $root 'var/desktop'
$recordPath = Join-Path $state 'process.json'
$livePointer = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KubeGuardFusion/live-install'
$lock = $null
$liveLock = $null
$locked = $false
$started = $null
$id = ''

function Read-ManagedProcess($record, [string]$expectedExe = $exe) {
    if ($record.id -cnotmatch '^[a-f0-9]{32}$' -or $record.pid -notmatch '^\d+$' -or $record.started -notmatch '^\d+$') {
        throw 'Desktop state has invalid process metadata.'
    }
    $process = Get-Process -Id ([int]$record.pid) -ErrorAction SilentlyContinue
    if (-not $process) { return $null }
    if ($process.StartTime.ToUniversalTime().Ticks.ToString() -cne [string]$record.started) { return $null }
    if (-not [string]::Equals($process.Path, $expectedExe, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Desktop state refers to a process with an unexpected executable path.'
    }
    return $process
}

function Request-Stop([Diagnostics.Process]$process, [string]$launchID, [string]$launchState = $state) {
    [IO.File]::WriteAllText((Join-Path $launchState "$launchID.stop"), '')
    if (-not $process.WaitForExit(28000)) { throw 'Fusion did not exit within 28 seconds. Review its startup log.' }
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

function Read-Build([string]$install) {
    $manifest = Get-Content -LiteralPath (Join-Path $install 'BUILD.json') -Raw | ConvertFrom-Json
    $binary = Join-Path $install 'KubeGuardFusion.exe'
    if ($manifest.version -cnotmatch '^M7(?:\.\d+){1,2}$' -or $manifest.revision -cnotmatch '^[a-f0-9]{40}$' -or
        $manifest.target -ne 'windows/amd64' -or $manifest.server_sha256 -ine (Get-FileHash -LiteralPath $binary).Hash) {
        throw 'Fusion build identity mismatch. Re-extract the complete Windows package.'
    }
    return $manifest
}

function Read-Address([string]$launchState, [string]$launchID) {
    $path = Join-Path $launchState "$launchID.address"
    if (!(Test-Path -LiteralPath $path -PathType Leaf)) { return }
    $url = [IO.File]::ReadAllText($path)
    if ($url -cmatch '^http://(?:127\.0\.0\.1|\[::1\]):[0-9]{1,5}$') { return $url }
}

function Read-Ready([string]$url, $build, [string]$mode) {
    if (!$url) { return }
    try {
        $health = (Read-LocalHttp "$url/health").Body | ConvertFrom-Json
        if ($health.service -eq 'kubeguard-fusion' -and $health.status -eq 'ok' -and
            $health.persistence -eq 'AVAILABLE' -and $health.version -ceq $build.version -and
            $health.revision -ceq $build.revision -and $health.mode -eq $mode -and
            ($mode -ne 'LIVE' -or $health.connection_management)) { return $health }
    } catch { }
}

function Open-Workbench([string]$url, [string]$launchID, [string]$mode) {
    if ($NoBrowser) { return }
    if ($mode -ne 'LIVE') { Start-Process -FilePath $url; return }
    $address = [Environment]::GetEnvironmentVariable('KGF_LIVE_ADDRESS', 'Process')
    $supervisor = [Environment]::GetEnvironmentVariable('KGF_SUPERVISOR_ID', 'Process')
    Push-Location $root
    try {
        $env:KGF_LIVE_ADDRESS = $url
        $env:KGF_SUPERVISOR_ID = $launchID
        $encodedPath = & $exe --prepare-browser
        if ($LASTEXITCODE -ne 0 -or $encodedPath -cnotmatch '^[A-Za-z0-9+/]+=*$') {
            throw 'Could not grant the browser session. Open the Live launcher again to retry.'
        }
        $path = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($encodedPath))
        Start-Process -FilePath $path
    } finally {
        [Environment]::SetEnvironmentVariable('KGF_LIVE_ADDRESS', $address, 'Process')
        [Environment]::SetEnvironmentVariable('KGF_SUPERVISOR_ID', $supervisor, 'Process')
        Pop-Location
    }
}

function Stop-PreviousLive([string]$install, [int]$listenerPID = 0) {
    if (!$install -or $install -ieq $root -or ![IO.Path]::IsPathRooted($install)) { return $false }
    $previousExe = Join-Path $install 'KubeGuardFusion.exe'
    $previousState = Join-Path $install 'var/desktop'
    $previousRecord = Join-Path $previousState 'process.json'
    if (!(Test-Path -LiteralPath $previousRecord -PathType Leaf) -or !(Test-Path -LiteralPath $previousExe -PathType Leaf)) {
        return $false
    }
    $metadata = Get-Content -LiteralPath $previousRecord -Raw | ConvertFrom-Json
    $process = Read-ManagedProcess $metadata $previousExe
    if (!$process) { return $false }
    if ($listenerPID -and $listenerPID -ne $process.Id) {
        $child = Get-CimInstance Win32_Process -Filter "ProcessId=$listenerPID"
        if (!$child -or $child.ParentProcessId -ne $process.Id -or $child.ExecutablePath -ine $previousExe) { return $false }
    }
    $previousBuild = Read-Build $install
    $address = Read-Address $previousState $metadata.id
    if ($listenerPID -and $address -ne 'http://127.0.0.1:18087') { return $false }
    $health = Read-Ready $address $previousBuild 'LIVE'
    if (!$health) {
        if ($metadata.mode -eq 'LIVE') { throw 'Another verified Live instance is starting or switching. Wait for it to become ready and retry.' }
        return $false
    }
    if ([version]($previousBuild.version.Substring(1)) -gt [version]($build.version.Substring(1))) {
        throw "A newer Fusion build is already running at $address. Use its Live launcher."
    }
    Request-Stop $process $metadata.id $previousState
    Write-Host "Stopped verified Fusion $($previousBuild.version) ($($previousBuild.revision)) at $address."
    return $true
}

try {
    $mode = if ($Live) { 'LIVE' } else { 'REPLAY' }
    if ($Live) {
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $liveLock = [Threading.Mutex]::new($false, "Local\KubeGuardFusion.Live.$sid")
        try { $locked = $liveLock.WaitOne(90000) } catch [Threading.AbandonedMutexException] { $locked = $true }
        if (!$locked) { throw 'Another Live start is in progress.' }
    }
    [void][IO.Directory]::CreateDirectory($state)
    try { $lock = [IO.File]::Open((Join-Path $state 'lifecycle.lock'), 'OpenOrCreate', 'ReadWrite', 'None') }
    catch { throw 'Another Fusion start or stop operation is in progress.' }

    if (Test-Path -LiteralPath $recordPath -PathType Leaf) {
        $record = Get-Content -LiteralPath $recordPath -Raw | ConvertFrom-Json
        $process = Read-ManagedProcess $record
        if ($process) {
            if ($Action -eq 'Start') {
                $build = Read-Build $root
                $url = Read-Address $state $record.id
                if (Read-Ready $url $build $mode) {
                    Open-Workbench $url $record.id $mode
                    Write-Host "Fusion $($build.version) is already running at $url."
                    exit 0
                }
                if (!$Live -or $record.mode -eq 'LIVE' -or !(Read-Ready $url $build 'REPLAY')) {
                    throw 'Fusion is starting or switching. Wait for it to become ready and retry.'
                }
            }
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
    $build = Read-Build $root
    if ($Live) {
        if (Test-Path -LiteralPath $livePointer -PathType Leaf) {
            [void](Stop-PreviousLive ([IO.File]::ReadAllText($livePointer)))
        }
        $existing = Get-NetTCPConnection -LocalPort 18087 -State Listen -ErrorAction SilentlyContinue |
            Where-Object { $_.LocalAddress -in @('127.0.0.1','0.0.0.0','::','::1') } | Select-Object -First 1
        if ($existing) {
            $owner = Get-Process -Id $existing.OwningProcess -ErrorAction SilentlyContinue
            if (!$owner -or [IO.Path]::GetFileName($owner.Path) -ine 'KubeGuardFusion.exe' -or
                !(Stop-PreviousLive ([IO.Path]::GetDirectoryName($owner.Path)) $existing.OwningProcess)) {
                throw "Port 18087 is occupied (PID $($existing.OwningProcess)). Close its owning application and retry."
            }
        }
        try {
            $legacy = (Read-LocalHttp 'http://127.0.0.1:5173/health').Body | ConvertFrom-Json
            if ($legacy.service -eq 'kubeguard-fusion') {
                Write-Warning 'The development workbench on 5173 is still running. Stop it from its original terminal with Ctrl+C. Use the managed Live workbench for cluster settings.'
            }
        } catch { }
    }
    if ($Live -and -not $ConfigPath) {
        $ConfigPath = Join-Path $root 'configs/app.demo.yaml'
    } elseif (-not $ConfigPath) {
        $ConfigPath = Join-Path $root 'configs/app.replay.yaml'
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
        $parameters = @{ FilePath=$exe; WorkingDirectory=$root; WindowStyle='Hidden'; PassThru=$true; RedirectStandardOutput=$stdout; RedirectStandardError=$stderr }
        if ($Live) { $parameters.ArgumentList = '--supervise' }
        $started = Start-Process @parameters
    } finally {
        foreach ($name in $envValues.Keys) { [Environment]::SetEnvironmentVariable($name, $previous[$name], 'Process') }
    }
    $record = @{ pid = $started.Id; id = $id; started = $started.StartTime.ToUniversalTime().Ticks.ToString()
                mode = $mode; revision = $build.revision }
    [IO.File]::WriteAllText($recordPath, ($record | ConvertTo-Json -Compress))

    $deadline = [DateTime]::UtcNow.AddSeconds(48)
    $addressPath = Join-Path $state "$id.address"
    $baseUrl = ''
    while ([DateTime]::UtcNow -lt $deadline) {
        if ($started.HasExited) {
            $started.WaitForExit()
            if (Select-String -LiteralPath $stdout,$stderr -SimpleMatch 'cannot bind HTTP listener' -Quiet) {
                throw "Fusion could not bind the configured port. See $stdout"
            }
            throw "Fusion exited during startup. Logs: $stdout and $stderr"
        }
        if (Test-Path -LiteralPath $addressPath -PathType Leaf) {
            $candidate = Read-Address $state $id
            if ($candidate) {
                try {
                    $health = Read-Ready $candidate $build $mode
                    $page = Read-LocalHttp "$candidate/"
                    if ($health -and $page.Type -like 'text/html*' -and -not $started.HasExited) {
                        $baseUrl = $candidate
                        break
                    }
                } catch { }
            }
        }
        Start-Sleep -Milliseconds 300
    }
    if (-not $baseUrl) { throw "Fusion did not become ready. Logs: $stdout and $stderr" }
    if ($Live) {
        [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($livePointer))
        [IO.File]::WriteAllText($livePointer, $root)
    }
    Write-Host "Fusion $($build.version) ($($build.revision)) ready at $baseUrl. Log: $stdout"
    try { Open-Workbench $baseUrl $id $mode } catch { Write-Warning $_.Exception.Message }
} catch {
    if ($started -and -not $started.HasExited) {
        try { Request-Stop $started $id } catch { Write-Warning $_.Exception.Message }
    }
    Write-Host $_.Exception.Message -ForegroundColor Red
    exit 1
} finally {
    if ($lock) { $lock.Dispose() }
    if ($locked) { $liveLock.ReleaseMutex() }
    if ($liveLock) { $liveLock.Dispose() }
}
