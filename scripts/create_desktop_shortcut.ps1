param(
    [string]$TargetExe = "",
    [string]$IconPath = "",
    [string]$ShortcutName = "Agent Octopus",
    [switch]$Remove = $false
)

$ErrorActionPreference = "Stop"

# Strictly Zero-Touch PATH & Registry: creates only a standard user Desktop .lnk shortcut.
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$DesktopDir = [Environment]::GetFolderPath("Desktop")
if (-not $DesktopDir) {
    throw "Could not resolve current user Desktop folder."
}
$ShortcutPath = Join-Path $DesktopDir "$ShortcutName.lnk"

if ($Remove) {
    if (Test-Path $ShortcutPath) {
        Remove-Item -LiteralPath $ShortcutPath -Force
        Write-Host "[+] Removed Desktop shortcut: $ShortcutPath" -ForegroundColor Green
    } else {
        Write-Host "[*] Desktop shortcut not present: $ShortcutPath" -ForegroundColor Yellow
    }
    exit 0
}

if (-not $TargetExe) {
    $candidates = @(
        (Join-Path $env:LOCALAPPDATA "AgentOctopus\start.exe"),
        (Join-Path $RepoRoot "target\release\start.exe"),
        (Join-Path $RepoRoot "target\debug\start.exe")
    )
    foreach ($cand in $candidates) {
        if (Test-Path $cand) {
            $TargetExe = $cand
            break
        }
    }
}
if (-not $TargetExe -or -not (Test-Path $TargetExe)) {
    throw "Could not find start.exe. Build first (`cargo build --release --bin start`) or pass -TargetExe."
}
$TargetExe = (Resolve-Path $TargetExe).Path
$WorkingDir = Split-Path -Parent $TargetExe

if (-not $IconPath) {
    $iconCandidates = @(
        (Join-Path $WorkingDir "assets\icons\agent_octopus.ico"),
        (Join-Path $WorkingDir "agent_octopus.ico"),
        (Join-Path $RepoRoot "assets\icons\agent_octopus.ico")
    )
    foreach ($ic in $iconCandidates) {
        if (Test-Path $ic) {
            $IconPath = (Resolve-Path $ic).Path
            break
        }
    }
}

$wsh = New-Object -ComObject WScript.Shell
try {
    $lnk = $wsh.CreateShortcut($ShortcutPath)
    $lnk.TargetPath = $TargetExe
    $lnk.WorkingDirectory = $WorkingDir
    $lnk.Description = "Launch Agent Octopus Zero-Trust Wasm, Kernel Patcher & AgentMesh Gateway"
    if ($IconPath -and (Test-Path $IconPath)) {
        $lnk.IconLocation = "$IconPath,0"
    } else {
        $lnk.IconLocation = "$TargetExe,0"
    }
    $lnk.Save()
} finally {
    [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($wsh)
}

Write-Host "[+] Desktop icon shortcut created:" -ForegroundColor Green
Write-Host "    Shortcut : $ShortcutPath" -ForegroundColor Green
Write-Host "    Target   : $TargetExe" -ForegroundColor Green
Write-Host "    Icon     : $(if ($IconPath) { $IconPath } else { $TargetExe })" -ForegroundColor Green
