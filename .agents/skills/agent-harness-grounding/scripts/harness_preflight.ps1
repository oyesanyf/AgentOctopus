param(
    [string]$Workspace = "."
)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path $Workspace).Path

Write-Host "=== AgentOctopus Harness Grounding Preflight ===" -ForegroundColor Cyan
Write-Host "Workspace: $root"

# 1. Check live Free Physical RAM (Low-RAM IDE stability guard)
$os = Get-CimInstance Win32_OperatingSystem
$freeGb = [math]::Round($os.FreePhysicalMemory / 1MB, 2)
$totalGb = [math]::Round($os.TotalVisibleMemorySize / 1MB, 2)
Write-Host ("Memory: Free={0:N2} GB / Total={1:N2} GB" -f $freeGb, $totalGb)
if ($freeGb -lt 1.5) {
    Write-Warning "Free physical RAM is below 1.5 GB ($freeGb GB). Close idle processes or run /compact before heavy builds."
}

# 2. Check required grounding files
$required = @(
    "AGENTS.md",
    ".antigravityignore",
    ".vscode/settings.json",
    "src/harness.rs",
    "bend/LAWS.bend",
    "formal/AgentOctopusFormal/AxiomAudit.lean"
)
$missing = @()
foreach ($rel in $required) {
    $full = Join-Path $root $rel
    if (-not (Test-Path $full -PathType Leaf)) {
        $missing += $rel
    }
}
if ($missing.Count -gt 0) {
    Write-Error ("Missing required grounding files: " + ($missing -join ", "))
    exit 2
}

$agentsBytes = (Get-Item (Join-Path $root "AGENTS.md")).Length
Write-Host "AGENTS.md size: $agentsBytes B (limit: 24000 B)"
if ($agentsBytes -gt 24000) {
    Write-Error "AGENTS.md exceeds the 24,000-byte Antigravity rule cap!"
    exit 2
}

# 3. Discover workspace skills
$skillsDir = Join-Path $root ".agents/skills"
$skills = Get-ChildItem -Path $skillsDir -Directory -ErrorAction SilentlyContinue |
    Where-Object { Test-Path (Join-Path $_.FullName "SKILL.md") } |
    Select-Object -ExpandProperty Name
Write-Host ("Discovered skills ({0}): {1}" -f $skills.Count, ($skills -join ", "))

# 4. Run octopus harness doctor + check if binary is available
$octopusBin = Get-Command octopus -ErrorAction SilentlyContinue
if (-not $octopusBin) {
    $localRelease = Join-Path $root "target/release/octopus.exe"
    if (Test-Path $localRelease) { $octopusBin = @{ Source = $localRelease } }
}
if ($octopusBin) {
    Write-Host "Running: $($octopusBin.Source) harness doctor --workspace $root"
    & $octopusBin.Source harness doctor --workspace $root
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    Write-Host "Running: $($octopusBin.Source) harness check --workspace $root"
    & $octopusBin.Source harness check --workspace $root
    exit $LASTEXITCODE
} else {
    Write-Host "Note: 'octopus' binary not built/installed yet. Run: cargo test --offline -j 1 --test agent_harness_tests"
    exit 0
}
