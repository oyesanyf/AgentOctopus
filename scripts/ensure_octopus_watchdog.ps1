# Ensures the Agent Octopus self-healing watchdog (start.exe --watchdog --port 5050)
# is running detached in the background so http://127.0.0.1:5050 stays alive across
# IDE language-server restarts or crashes.
param(
    [int]$Port = 5050
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$StartExe = Join-Path $RepoRoot "target\release\start.exe"

if (-not (Test-Path $StartExe)) {
    throw "Release binary not found at $StartExe. Run: cargo build --release --bin start"
}

$Existing = Get-CimInstance Win32_Process -Filter "Name = 'start.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -like "*--watchdog*" }

if ($Existing) {
    Write-Output "[WATCHDOG] Already active (PID $($Existing[0].ProcessId)) supervising http://127.0.0.1:$Port"
    exit 0
}

$Proc = Start-Process -FilePath $StartExe `
    -ArgumentList "--watchdog", "--port", "$Port" `
    -WorkingDirectory $RepoRoot `
    -WindowStyle Hidden `
    -PassThru

Write-Output "[WATCHDOG] Started detached supervisor PID $($Proc.Id) for http://127.0.0.1:$Port"
