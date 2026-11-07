# Print the path of ISCC.exe (the Inno Setup compiler) on a self-hosted
# Windows runner. Uses an installed Inno Setup 6 when there is one; otherwise
# installs it for the runner's user only (no admin rights) into the runner's
# tool cache, from jrsoftware.org.
$ErrorActionPreference = 'Stop'
$candidates = @(
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
)
if ($env:RUNNER_TOOL_CACHE) { $candidates += Join-Path $env:RUNNER_TOOL_CACHE 'innosetup6\ISCC.exe' }
$found = $candidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if ($found) { return $found }
$cmd = Get-Command ISCC.exe -ErrorAction SilentlyContinue
if ($cmd) { return $cmd.Source }

$root = $env:RUNNER_TOOL_CACHE ?? $env:RUNNER_TEMP
$dir = Join-Path $root 'innosetup6'
$setup = Join-Path $env:RUNNER_TEMP 'innosetup.exe'
Invoke-WebRequest -Uri 'https://jrsoftware.org/download.php/is.exe' -OutFile $setup
$p = Start-Process -FilePath $setup -Wait -PassThru -ArgumentList @(
    '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/SP-', '/CURRENTUSER', "/DIR=$dir"
)
if ($p.ExitCode) { throw "Inno Setup install failed ($($p.ExitCode))" }
$iscc = Join-Path $dir 'ISCC.exe'
if (-not (Test-Path $iscc)) { throw "ISCC.exe not found after installing Inno Setup into $dir" }
return $iscc
