# Make rustup and cargo available to the following steps on a self-hosted
# Windows runner. Uses an existing installation when there is one; otherwise
# installs rustup for the runner's user (no admin rights, no PATH change
# outside this job) from the official rustup-init.
$ErrorActionPreference = 'Stop'
$cargoBin = Join-Path ($env:CARGO_HOME ?? (Join-Path $env:USERPROFILE '.cargo')) 'bin'
if (-not (Get-Command rustup -ErrorAction SilentlyContinue)) {
    if (-not (Test-Path (Join-Path $cargoBin 'rustup.exe'))) {
        $init = Join-Path $env:RUNNER_TEMP 'rustup-init.exe'
        Invoke-WebRequest -Uri 'https://static.rust-lang.org/rustup/dist/x86_64-pc-windows-msvc/rustup-init.exe' -OutFile $init
        & $init -y --no-modify-path --profile minimal --default-toolchain stable
        if ($LASTEXITCODE) { throw "rustup-init failed ($LASTEXITCODE)" }
    }
    $env:PATH = "$cargoBin;$env:PATH"
}
# Later steps get cargo's bin folder on PATH too.
Add-Content -Path $env:GITHUB_PATH -Value $cargoBin
rustup --version
