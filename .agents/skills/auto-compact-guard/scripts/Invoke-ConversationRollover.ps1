param(
    [string]$HandoffPath = '',
    [string]$Task = '',
    [string]$Title = '',
    [string]$Model = 'flash',
    [string[]]$Tags = @('auto-compacted'),
    [string]$Workspace = '.',
    [switch]$ArchiveCurrent,
    [switch]$PinNew,
    [switch]$DryRun,
    [switch]$Json
)

$ErrorActionPreference = 'Stop'
Import-Module -Name (Join-Path $PSScriptRoot 'AutoCompactLib.psm1') -Force

$res = Invoke-ConversationRollover `
    -HandoffPath $HandoffPath `
    -Task $Task `
    -Title $Title `
    -Model $Model `
    -Tags $Tags `
    -WorkspacePath $Workspace `
    -ArchiveCurrent:$ArchiveCurrent `
    -PinNew:$PinNew `
    -DryRun:$DryRun

if ($Json) {
    [Console]::Out.WriteLine((ConvertTo-CompactJson -InputObject $res -Depth 10 -Pretty))
} elseif ($res.dryRun) {
    Write-Host "=== Auto-Compact Rollover (Dry Run) ===" -ForegroundColor Cyan
    Write-Host "Title      : $($res.createRequest.title)"
    Write-Host "Model      : $($res.createRequest.model)"
    Write-Host "Handoff    : $(if ($res.handoffUsed) { $res.handoffUsed } else { '(live snapshot)' })"
    Write-Host "ArchiveOld : $($res.archiveCurrent)"
} else {
    Write-Host "Created compacted conversation: $($res.newConversationId)" -ForegroundColor Green
    Write-Host "Title          : $($res.title)"
    Write-Host "ArchivedSource : $($res.archivedSource)"
}
