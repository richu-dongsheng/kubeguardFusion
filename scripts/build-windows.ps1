[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Output,
    [string]$Revision = 'HEAD',
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')][string]$Version = 'M7'
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$destination = [IO.Path]::GetFullPath($Output)
if (Test-Path -LiteralPath $destination) { throw 'Choose a new build output directory.' }
$scratch = Join-Path ([IO.Path]::GetTempPath()) ('kgf-build-' + [Guid]::NewGuid().ToString('N'))
$source = Join-Path $scratch 'source'
[void][IO.Directory]::CreateDirectory($source)
$previous = @{}
foreach ($name in @('GOOS','GOARCH','CGO_ENABLED')) { $previous[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
try {
    $commit = git -C $root rev-parse --verify --end-of-options "$Revision^{commit}"
    if ($LASTEXITCODE -or $commit -cnotmatch '^[0-9a-f]{40}$') { throw 'Could not resolve build commit.' }
    $archive = Join-Path $scratch 'source.zip'
    git -C $root archive --format=zip --output=$archive $commit
    if ($LASTEXITCODE) { throw 'Git source archive failed.' }
    Expand-Archive -LiteralPath $archive -DestinationPath $source
    Push-Location (Join-Path $source 'web')
    try {
        npm.cmd ci --no-audit --no-fund
        if ($LASTEXITCODE) { throw 'npm ci failed.' }
        npm.cmd run build
        if ($LASTEXITCODE) { throw 'React production build failed.' }
    } finally { Pop-Location }

    [void][IO.Directory]::CreateDirectory($destination)
    Push-Location $source
    try {
        $env:GOOS = 'windows'
        $env:GOARCH = 'amd64'
        $env:CGO_ENABLED = '0'
        $server = Join-Path $destination 'KubeGuardFusion.exe'
        $doctor = Join-Path $destination 'KubeGuardDoctor.exe'
        go build -trimpath -buildvcs=false -ldflags "-X main.releaseVersion=$Version -X main.releaseRevision=$commit" -o $server ./cmd/server
        if ($LASTEXITCODE) { throw 'Windows server build failed.' }
        go build -trimpath -buildvcs=false -o $doctor ./cmd/doctor
        if ($LASTEXITCODE) { throw 'Windows Doctor build failed.' }
    } finally { Pop-Location }

    foreach ($dir in @('web','scripts','configs')) { [void][IO.Directory]::CreateDirectory((Join-Path $destination $dir)) }
    Copy-Item -LiteralPath (Join-Path $source 'web/dist') -Destination (Join-Path $destination 'web') -Recurse
    foreach ($file in @('scripts/start-demo.ps1','scripts/doctor.ps1','configs/app.demo.yaml','configs/app.replay.yaml')) {
        if ($file -eq 'configs/app.replay.yaml' -and -not (Test-Path -LiteralPath (Join-Path $source $file) -PathType Leaf)) { continue }
        Copy-Item -LiteralPath (Join-Path $source $file) -Destination (Join-Path $destination $file)
    }
    # Match only the three versioned root launchers without locale-dependent PS 5 parsing.
    $launchers = @(Get-ChildItem -LiteralPath $source -File -Filter '*.cmd')
    if ($launchers.Count -ne 3) { throw 'Unexpected root launcher inventory.' }
    $launchers | Copy-Item -Destination $destination
    $metadata = [ordered]@{
        version = $Version
        revision = $commit
        target = 'windows/amd64'
        go = (go version)
        node = (node --version)
        built_at_utc = [datetime]::UtcNow.ToString('o')
        server_sha256 = (Get-FileHash -LiteralPath $server).Hash.ToLowerInvariant()
        doctor_sha256 = (Get-FileHash -LiteralPath $doctor).Hash.ToLowerInvariant()
    }
    [IO.File]::WriteAllText((Join-Path $destination 'BUILD.json'), ($metadata | ConvertTo-Json))
    Write-Host "Built $Version from $commit in $destination"
} finally {
    foreach ($name in $previous.Keys) { [Environment]::SetEnvironmentVariable($name, $previous[$name], 'Process') }
    $resolvedScratch = (Resolve-Path -LiteralPath $scratch).Path
    $tempRoot = (Resolve-Path -LiteralPath ([IO.Path]::GetTempPath())).Path.TrimEnd('\')
    if ([IO.Path]::GetDirectoryName($resolvedScratch) -ieq $tempRoot -and [IO.Path]::GetFileName($resolvedScratch) -cmatch '^kgf-build-[a-f0-9]{32}$') {
        Remove-Item -LiteralPath $resolvedScratch -Recurse -Force
    }
}
