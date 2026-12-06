Set-StrictMode -Version Latest

$script:Utf8NoBom = [System.Text.UTF8Encoding]::new($false)

function Get-SafeProp {
    <#
    .SYNOPSIS
        Safely reads an optional property from a PSCustomObject or dictionary under StrictMode.
    #>
    param(
        $InputObject,
        [Parameter(Mandatory = $true)]
        [string]$Name,
        $Default = $null
    )
    if ($null -eq $InputObject) {
        return $Default
    }
    if ($InputObject -is [System.Collections.IDictionary]) {
        if ($InputObject.Contains($Name)) {
            return $InputObject[$Name]
        }
        return $Default
    }
    $prop = $InputObject.PSObject.Properties[$Name]
    if ($null -ne $prop) {
        return $prop.Value
    }
    return $Default
}

function ConvertTo-CompactJson {
    <#
    .SYNOPSIS
        Serializes an object as single-line JSON with sufficient depth for PS 5.1.
    #>
    param(
        [Parameter(Mandatory = $true)]
        $InputObject,
        [int]$Depth = 10,
        [switch]$Pretty
    )
    if ($Pretty) {
        return ($InputObject | ConvertTo-Json -Depth $Depth)
    }
    return ($InputObject | ConvertTo-Json -Depth $Depth -Compress)
}

function Write-Utf8NoBomFile {
    <#
    .SYNOPSIS
        Atomically writes UTF-8 (no BOM) content after validating non-symlink target paths.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [Parameter(Mandatory = $true)]
        [string]$Content
    )
    if (-not (Test-SafeNonSymlinkPath -Path $Path -AllowNonExistent)) {
        throw "Refused unsafe or symlinked path: $Path"
    }
    $full = [System.IO.Path]::GetFullPath($Path)
    $parent = [System.IO.Path]::GetDirectoryName($full)
    if (-not [string]::IsNullOrWhiteSpace($parent) -and -not (Test-Path -LiteralPath $parent)) {
        [void][System.IO.Directory]::CreateDirectory($parent)
    }
    $tmp = "$full.tmp.$([Guid]::NewGuid().ToString('N'))"
    [System.IO.File]::WriteAllText($tmp, $Content, $script:Utf8NoBom)
    if (Test-Path -LiteralPath $full) {
        [System.IO.File]::Delete($full)
    }
    [System.IO.File]::Move($tmp, $full)
}

function Test-SafeNonSymlinkPath {
    <#
    .SYNOPSIS
        Fail-closed path validator rejecting null bytes, reparse points/symlinks, and traversal outside ExpectedRoot.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [string]$ExpectedRoot = '',
        [switch]$AllowNonExistent
    )
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path.IndexOf([char]0) -ge 0) {
        return $false
    }
    try {
        $full = [System.IO.Path]::GetFullPath($Path)
    } catch {
        return $false
    }

    if (-not [string]::IsNullOrWhiteSpace($ExpectedRoot)) {
        try {
            $rootFull = [System.IO.Path]::GetFullPath($ExpectedRoot).TrimEnd('\', '/')
            $rootPrefix = $rootFull + [System.IO.Path]::DirectorySeparatorChar
            $cmp = [System.StringComparison]::OrdinalIgnoreCase
            if (-not ($full.Equals($rootFull, $cmp) -or $full.StartsWith($rootPrefix, $cmp))) {
                return $false
            }
        } catch {
            return $false
        }
    }

    if (-not $AllowNonExistent -and -not (Test-Path -LiteralPath $full)) {
        return $false
    }

    # Walk existing segments from target up to root and reject any symlink / junction (ReparsePoint).
    $probe = $full
    $pathRoot = [System.IO.Path]::GetPathRoot($full)
    while (-not [string]::IsNullOrWhiteSpace($probe)) {
        if (Test-Path -LiteralPath $probe) {
            try {
                $item = Get-Item -LiteralPath $probe -Force -ErrorAction Stop
                if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                    return $false
                }
            } catch {
                return $false
            }
        }
        if ($probe.Equals($pathRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
            break
        }
        $next = [System.IO.Path]::GetDirectoryName($probe)
        if ($next -eq $probe) {
            break
        }
        $probe = $next
    }
    return $true
}

function Protect-RedactedText {
    <#
    .SYNOPSIS
        Scrubs likely credentials/tokens and bounds snippet length before persistence or UI display.
    #>
    param(
        [AllowNull()]
        [string]$Text,
        [int]$MaxLength = 240,
        [switch]$SingleLine
    )
    if ([string]::IsNullOrEmpty($Text)) {
        return ''
    }
    $clean = $Text
    $patterns = @(
        '(?i)(Authorization\s*:\s*Bearer\s+)[A-Za-z0-9\-._~+/]+=*',
        '(?i)(x-antigravity-csrf-token\s*[:=]\s*["'']?)[A-Za-z0-9\-._~+/=]{8,}(["'']?)',
        '(?i)(ANTIGRAVITY_CSRF_TOKEN\s*[:=]\s*["'']?)[A-Za-z0-9\-._~+/=]{8,}(["'']?)',
        '(?i)((?:api[_-]?key|access[_-]?token|secret|password|csrf[_-]?token|bearer)\s*[:=]\s*["'']?)[A-Za-z0-9\-._~+/=]{12,}(["'']?)'
    )
    $clean = [regex]::Replace($clean, $patterns[0], '$1[REDACTED_TOKEN]')
    $clean = [regex]::Replace($clean, $patterns[1], '$1[REDACTED_CSRF]$2')
    $clean = [regex]::Replace($clean, $patterns[2], '$1[REDACTED_CSRF]$2')
    $clean = [regex]::Replace($clean, $patterns[3], '$1[REDACTED_SECRET]$2')

    $standalonePatterns = @(
        '\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{16,}\b',
        '\bgithub_pat_[A-Za-z0-9_]{20,}\b',
        '\bsk-[A-Za-z0-9\-_]{16,}\b',
        '\bAIza[0-9A-Za-z\-_]{20,}\b'
    )
    foreach ($sp in $standalonePatterns) {
        $clean = [regex]::Replace($clean, $sp, '[REDACTED_KEY]')
    }

    if ($SingleLine) {
        $clean = [regex]::Replace($clean, '[\r\n\t]+', ' ')
        $clean = [regex]::Replace($clean, ' {2,}', ' ').Trim()
    } else {
        $clean = $clean.Trim()
    }

    if ($MaxLength -gt 3 -and $clean.Length -gt $MaxLength) {
        return $clean.Substring(0, $MaxLength - 3).TrimEnd() + '...'
    }
    return $clean
}

function Get-HostTelemetry {
    <#
    .SYNOPSIS
        Collects live host RAM and Antigravity language_server memory usage without heavy scans.
    #>
    param(
        [hashtable]$MockTelemetry = $null
    )
    if ($null -ne $MockTelemetry) {
        return [ordered]@{
            FreeRamGB        = [double]$MockTelemetry.FreeRamGB
            TotalRamGB       = [double]$MockTelemetry.TotalRamGB
            LanguageServerMB = [double]$MockTelemetry.LanguageServerMB
        }
    }

    $freeGB = 0.0
    $totalGB = 8.0
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        if ($os) {
            $freeGB = [math]::Round(($os.FreePhysicalMemory / 1MB), 2)
            $totalGB = [math]::Round(($os.TotalVisibleMemorySize / 1MB), 2)
        }
    } catch {
        # Leave conservative fallback totals if CIM fails transiently.
    }

    $lsBytes = 0L
    try {
        $lsProcs = @(Get-Process -Name 'language_server*' -ErrorAction SilentlyContinue)
        foreach ($p in $lsProcs) {
            $lsBytes += [int64]$p.WorkingSet64
        }
    } catch {
        $lsBytes = 0L
    }

    return [ordered]@{
        FreeRamGB        = $freeGB
        TotalRamGB       = $totalGB
        LanguageServerMB = [math]::Round(($lsBytes / 1MB), 1)
    }
}

function Get-AdaptiveAutoCompactConfig {
    <#
    .SYNOPSIS
        Derives adaptive compaction thresholds from host TotalRAM_GB plus optional env overrides.
    #>
    param(
        [double]$TotalRamGB = 8.0,
        [hashtable]$Overrides = $null
    )
    if ($TotalRamGB -le 9.5) {
        $cfg = [ordered]@{
            Tier                  = 'low_ram_8gb'
            MaxContextTokens      = 85000
            MaxSteps              = 160
            MaxInvocations        = 24
            MaxTranscriptMB       = 6.0
            MaxTranscriptFullMB   = 24.0
            MaxLanguageServerMB   = 1100.0
            MinFreeRamGB          = 1.50
            LowRamMinSteps        = 45
            LowRamMinTokens       = 40000
            CheckpointMinSteps    = 12
            WarnCooldownSteps     = 24
            WarnCooldownInvocations = 6
        }
    } elseif ($TotalRamGB -le 18.0) {
        $cfg = [ordered]@{
            Tier                  = 'medium_16gb'
            MaxContextTokens      = 120000
            MaxSteps              = 260
            MaxInvocations        = 35
            MaxTranscriptMB       = 12.0
            MaxTranscriptFullMB   = 48.0
            MaxLanguageServerMB   = 1800.0
            MinFreeRamGB          = 2.00
            LowRamMinSteps        = 75
            LowRamMinTokens       = 60000
            CheckpointMinSteps    = 15
            WarnCooldownSteps     = 30
            WarnCooldownInvocations = 8
        }
    } else {
        $cfg = [ordered]@{
            Tier                  = 'high_ram'
            MaxContextTokens      = 160000
            MaxSteps              = 400
            MaxInvocations        = 50
            MaxTranscriptMB       = 20.0
            MaxTranscriptFullMB   = 80.0
            MaxLanguageServerMB   = 2600.0
            MinFreeRamGB          = 2.50
            LowRamMinSteps        = 100
            LowRamMinTokens       = 80000
            CheckpointMinSteps    = 20
            WarnCooldownSteps     = 40
            WarnCooldownInvocations = 10
        }
    }

    $envIntMap = @{
        AGENTOCTOPUS_AUTOCOMPACT_MAX_TOKENS       = 'MaxContextTokens'
        AGENTOCTOPUS_AUTOCOMPACT_MAX_STEPS        = 'MaxSteps'
        AGENTOCTOPUS_AUTOCOMPACT_MAX_INVOCATIONS  = 'MaxInvocations'
        AGENTOCTOPUS_AUTOCOMPACT_COOLDOWN_STEPS   = 'WarnCooldownSteps'
    }
    foreach ($envKey in $envIntMap.Keys) {
        $raw = [Environment]::GetEnvironmentVariable($envKey)
        $parsed = 0
        if (-not [string]::IsNullOrWhiteSpace($raw) -and [int]::TryParse($raw, [ref]$parsed) -and $parsed -gt 0) {
            $cfg[$envIntMap[$envKey]] = $parsed
        }
    }

    $envDoubleMap = @{
        AGENTOCTOPUS_AUTOCOMPACT_MAX_LS_MB      = 'MaxLanguageServerMB'
        AGENTOCTOPUS_AUTOCOMPACT_MIN_FREE_RAM   = 'MinFreeRamGB'
        AGENTOCTOPUS_AUTOCOMPACT_MAX_TRANS_MB   = 'MaxTranscriptMB'
    }
    foreach ($envKey in $envDoubleMap.Keys) {
        $raw = [Environment]::GetEnvironmentVariable($envKey)
        $parsed = 0.0
        if (-not [string]::IsNullOrWhiteSpace($raw) -and [double]::TryParse($raw, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$parsed) -and $parsed -gt 0) {
            $cfg[$envDoubleMap[$envKey]] = $parsed
        }
    }

    if ($null -ne $Overrides) {
        foreach ($k in $Overrides.Keys) {
            if ($cfg.Contains($k)) {
                $cfg[$k] = $Overrides[$k]
            }
        }
    }
    return $cfg
}

function Format-UserRequestSnippet {
    param(
        [AllowNull()]
        [string]$RawContent
    )
    if ([string]::IsNullOrWhiteSpace($RawContent)) {
        return ''
    }
    $text = $RawContent
    $m = [regex]::Match($text, '(?s)<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>')
    if ($m.Success) {
        $text = $m.Groups[1].Value
    } else {
        $text = [regex]::Replace($text, '(?s)<ADDITIONAL_METADATA>.*?</ADDITIONAL_METADATA>', '')
        $text = [regex]::Replace($text, '(?s)<USER_SETTINGS_CHANGE>.*?</USER_SETTINGS_CHANGE>', '')
        $text = [regex]::Replace($text, '(?s)<CONTEXT_SUMMARY>.*?</CONTEXT_SUMMARY>', '')
    }
    return Protect-RedactedText -Text $text -MaxLength 220 -SingleLine
}

function Read-BoundedTranscriptMetrics {
    <#
    .SYNOPSIS
        Streams transcript.jsonl in constant memory without loading transcript_full.jsonl.
    #>
    param(
        [AllowNull()]
        [string]$TranscriptPath,
        [int]$RecentUserLimit = 6,
        [int]$RecentActionLimit = 6
    )
    $result = [ordered]@{
        Exists             = $false
        TranscriptMB       = 0.0
        TranscriptFullMB   = 0.0
        StepCount          = 0
        LatestContextTokens = 0
        InputTokens        = 0
        CacheReadTokens    = 0
        OutputTokens       = 0
        Model              = ''
        LastUpdated        = ''
        RecentUserRequests = @()
        RecentModelActions = @()
        LatestThinking     = ''
    }

    if ([string]::IsNullOrWhiteSpace($TranscriptPath)) {
        return $result
    }
    if (-not (Test-SafeNonSymlinkPath -Path $TranscriptPath)) {
        return $result
    }

    try {
        $fi = [System.IO.FileInfo]::new($TranscriptPath)
        if (-not $fi.Exists) {
            return $result
        }
        $result.Exists = $true
        $result.TranscriptMB = [math]::Round(($fi.Length / 1MB), 3)

        $fullCandidate = Join-Path $fi.DirectoryName 'transcript_full.jsonl'
        if ((Test-Path -LiteralPath $fullCandidate) -and (Test-SafeNonSymlinkPath -Path $fullCandidate)) {
            $fullInfo = [System.IO.FileInfo]::new($fullCandidate)
            $result.TranscriptFullMB = [math]::Round(($fullInfo.Length / 1MB), 3)
        }
    } catch {
        return $result
    }

    $userQueue = [System.Collections.Generic.Queue[string]]::new()
    $plannerQueue = [System.Collections.Generic.Queue[string]]::new()
    $lineCount = 0

    $fs = $null
    $sr = $null
    try {
        $fs = [System.IO.FileStream]::new(
            $TranscriptPath,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::ReadWrite
        )
        $sr = [System.IO.StreamReader]::new($fs, [System.Text.Encoding]::UTF8)
        while (-not $sr.EndOfStream) {
            $line = $sr.ReadLine()
            if ([string]::IsNullOrWhiteSpace($line)) {
                continue
            }
            $lineCount++
            if ($line.IndexOf('"USER_INPUT"', [System.StringComparison]::Ordinal) -ge 0) {
                if ($userQueue.Count -ge ($RecentUserLimit * 2)) {
                    [void]$userQueue.Dequeue()
                }
                $userQueue.Enqueue($line)
            }
            if ($line.IndexOf('"PLANNER_RESPONSE"', [System.StringComparison]::Ordinal) -ge 0) {
                if ($plannerQueue.Count -ge $RecentActionLimit) {
                    [void]$plannerQueue.Dequeue()
                }
                $plannerQueue.Enqueue($line)
            }
        }
    } catch {
        # Return partial counts safely if file is locked mid-write.
    } finally {
        if ($null -ne $sr) { $sr.Dispose() }
        if ($null -ne $fs) { $fs.Dispose() }
    }

    $result.StepCount = $lineCount

    $userRequests = [System.Collections.Generic.List[string]]::new()
    foreach ($uLine in $userQueue) {
        try {
            $uObj = $uLine | ConvertFrom-Json
            $uType = [string](Get-SafeProp $uObj 'type' '')
            $uContent = Get-SafeProp $uObj 'content' $null
            if ($uType -eq 'USER_INPUT' -and $null -ne $uContent) {
                $snippet = Format-UserRequestSnippet -RawContent ([string]$uContent)
                if (-not [string]::IsNullOrWhiteSpace($snippet) -and $snippet -ne '/compact') {
                    $userRequests.Add($snippet)
                }
            }
        } catch {
            # Ignore malformed partial JSONL tail lines.
        }
    }
    if ($userRequests.Count -gt $RecentUserLimit) {
        $startIdx = $userRequests.Count - $RecentUserLimit
        $result.RecentUserRequests = @($userRequests.GetRange($startIdx, $RecentUserLimit))
    } else {
        $result.RecentUserRequests = @($userRequests.ToArray())
    }

    $actions = [System.Collections.Generic.List[string]]::new()
    $lastPlannerObj = $null
    foreach ($pLine in $plannerQueue) {
        try {
            $pObj = $pLine | ConvertFrom-Json
            if ([string](Get-SafeProp $pObj 'type' '') -eq 'PLANNER_RESPONSE') {
                $lastPlannerObj = $pObj
                $stepVal = Get-SafeProp $pObj 'step_index' $null
                $stepLabel = if ($null -ne $stepVal) { "step=$stepVal" } else { 'step=?' }
                $toolNames = @()
                $toolCalls = Get-SafeProp $pObj 'tool_calls' $null
                if ($null -ne $toolCalls) {
                    foreach ($tc in $toolCalls) {
                        $tcName = Get-SafeProp $tc 'name' $null
                        if ($null -ne $tcName) {
                            $toolNames += [string]$tcName
                        }
                    }
                }
                $thinkRaw = Get-SafeProp $pObj 'thinking' $null
                if ($toolNames.Count -gt 0) {
                    $actions.Add("$stepLabel tools=$($toolNames -join ',')")
                } elseif ($null -ne $thinkRaw) {
                    $think = Protect-RedactedText -Text ([string]$thinkRaw) -MaxLength 110 -SingleLine
                    if (-not [string]::IsNullOrWhiteSpace($think)) {
                        $actions.Add("$stepLabel note=$think")
                    }
                }
            }
        } catch {
            # Ignore partial line.
        }
    }
    $result.RecentModelActions = @($actions.ToArray())

    if ($null -ne $lastPlannerObj) {
        $rawIn = Get-SafeProp $lastPlannerObj 'input_tokens' 0L
        $rawCache = Get-SafeProp $lastPlannerObj 'cache_read_tokens' 0L
        $rawOut = Get-SafeProp $lastPlannerObj 'output_tokens' 0L
        $inTok = if ($null -ne $rawIn) { [int64]$rawIn } else { 0L }
        $cacheTok = if ($null -ne $rawCache) { [int64]$rawCache } else { 0L }
        $outTok = if ($null -ne $rawOut) { [int64]$rawOut } else { 0L }
        $result.InputTokens = [int]$inTok
        $result.CacheReadTokens = [int]$cacheTok
        $result.OutputTokens = [int]$outTok
        $result.LatestContextTokens = [int]($inTok + $cacheTok + $outTok)
        $mVal = Get-SafeProp $lastPlannerObj 'model' $null
        $cVal = Get-SafeProp $lastPlannerObj 'created_at' $null
        $tVal = Get-SafeProp $lastPlannerObj 'thinking' $null
        if ($null -ne $mVal) { $result.Model = [string]$mVal }
        if ($null -ne $cVal) { $result.LastUpdated = [string]$cVal }
        if ($null -ne $tVal) {
            $result.LatestThinking = Protect-RedactedText -Text ([string]$tVal) -MaxLength 240 -SingleLine
        }
    }

    return $result
}

function Get-GitWorkspaceSummary {
    <#
    .SYNOPSIS
        Captures concise branch, HEAD SHA, and dirty file list without traversing ignored directories.
    #>
    param(
        [AllowNull()]
        [string]$WorkspacePath
    )
    $summary = [ordered]@{
        IsGitRepo   = $false
        Branch      = ''
        HeadShort   = ''
        DirtyCount  = 0
        DirtyFiles  = @()
    }
    if ([string]::IsNullOrWhiteSpace($WorkspacePath) -or -not (Test-Path -LiteralPath $WorkspacePath)) {
        return $summary
    }
    if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
        return $summary
    }

    try {
        $branch = & git -C $WorkspacePath rev-parse --abbrev-ref HEAD 2>$null
        if ($LASTEXITCODE -ne 0) {
            return $summary
        }
        $head = & git -C $WorkspacePath rev-parse --short HEAD 2>$null
        $statusLines = @(& git -C $WorkspacePath status --short 2>$null)
        $summary.IsGitRepo = $true
        $summary.Branch = ([string]$branch).Trim()
        $summary.HeadShort = ([string]$head).Trim()
        $summary.DirtyCount = $statusLines.Count
        if ($statusLines.Count -gt 0) {
            $maxShow = [math]::Min(12, $statusLines.Count)
            $trimmed = @()
            for ($i = 0; $i -lt $maxShow; $i++) {
                $trimmed += (Protect-RedactedText -Text ([string]$statusLines[$i]) -MaxLength 100 -SingleLine)
            }
            $summary.DirtyFiles = $trimmed
        }
    } catch {
        # Best effort only.
    }
    return $summary
}

function Test-CompactionTrigger {
    <#
    .SYNOPSIS
        Evaluates adaptive compaction triggers (Warning / Critical / Normal) and alert cooldown state.
    #>
    param(
        [Parameter(Mandatory = $true)]
        $HostTelemetry,
        [Parameter(Mandatory = $true)]
        $TranscriptMetrics,
        [Parameter(Mandatory = $true)]
        $Config,
        [int]$InvocationNum = 0,
        [hashtable]$PreviousState = $null
    )
    $reasons = [System.Collections.Generic.List[string]]::new()
    $severity = 'Normal'

    $tokens = [int]$TranscriptMetrics.LatestContextTokens
    $steps = [int]$TranscriptMetrics.StepCount
    $transMB = [double]$TranscriptMetrics.TranscriptMB
    $transFullMB = [double]$TranscriptMetrics.TranscriptFullMB
    $lsMB = [double]$HostTelemetry.LanguageServerMB
    $freeRam = [double]$HostTelemetry.FreeRamGB

    if ($tokens -ge [int]$Config.MaxContextTokens) {
        $reasons.Add("context_tokens=$tokens >= $($Config.MaxContextTokens)")
        if ($tokens -ge [math]::Round($Config.MaxContextTokens * 1.35)) {
            $severity = 'Critical'
        } else {
            $severity = 'Warning'
        }
    }

    if ($steps -ge [int]$Config.MaxSteps) {
        $reasons.Add("transcript_steps=$steps >= $($Config.MaxSteps)")
        if ($steps -ge [math]::Round($Config.MaxSteps * 1.5)) {
            $severity = 'Critical'
        } elseif ($severity -eq 'Normal') {
            $severity = 'Warning'
        }
    }

    if ($InvocationNum -ge [int]$Config.MaxInvocations) {
        $reasons.Add("invocation_num=$InvocationNum >= $($Config.MaxInvocations)")
        if ($severity -eq 'Normal') { $severity = 'Warning' }
    }

    if ($transMB -ge [double]$Config.MaxTranscriptMB) {
        $reasons.Add("transcript_mb=$transMB >= $($Config.MaxTranscriptMB)")
        if ($transMB -ge ($Config.MaxTranscriptMB * 1.75)) {
            $severity = 'Critical'
        } elseif ($severity -eq 'Normal') {
            $severity = 'Warning'
        }
    }

    if ($transFullMB -ge [double]$Config.MaxTranscriptFullMB) {
        $reasons.Add("transcript_full_mb=$transFullMB >= $($Config.MaxTranscriptFullMB)")
        if ($transFullMB -ge ($Config.MaxTranscriptFullMB * 1.75)) {
            $severity = 'Critical'
        } elseif ($severity -eq 'Normal') {
            $severity = 'Warning'
        }
    }

    if ($lsMB -ge [double]$Config.MaxLanguageServerMB) {
        $reasons.Add("language_server_mb=$lsMB >= $($Config.MaxLanguageServerMB)")
        if ($lsMB -ge ($Config.MaxLanguageServerMB * 1.45)) {
            $severity = 'Critical'
        } elseif ($severity -eq 'Normal') {
            $severity = 'Warning'
        }
    }

    # Compound low-RAM trigger: avoid spamming immediately after a clean /compact when context is tiny.
    if ($freeRam -lt [double]$Config.MinFreeRamGB) {
        $meaningfulContext = (
            $steps -ge [int]$Config.LowRamMinSteps -or
            $tokens -ge [int]$Config.LowRamMinTokens -or
            $lsMB -ge ($Config.MaxLanguageServerMB * 0.70) -or
            $transMB -ge 2.0
        )
        if ($meaningfulContext) {
            $reasons.Add("low_free_ram_gb=$freeRam < $($Config.MinFreeRamGB) with active context growth")
            if ($freeRam -lt 0.45 -and ($steps -ge [int]$Config.LowRamMinSteps -or $tokens -ge [int]$Config.LowRamMinTokens)) {
                $severity = 'Critical'
            } elseif ($severity -eq 'Normal') {
                $severity = 'Warning'
            }
        }
    }

    $shouldNotify = $false
    if ($severity -ne 'Normal') {
        $prevSev = [string](Get-SafeProp $PreviousState 'lastWarnSeverity' '')
        if ([string]::IsNullOrWhiteSpace($prevSev)) {
            $shouldNotify = $true
        } else {
            $prevStep = [int](Get-SafeProp $PreviousState 'lastWarnStep' 0)
            $prevInv = [int](Get-SafeProp $PreviousState 'lastWarnInvocation' 0)
            $escalated = ($prevSev -ne 'Critical' -and $severity -eq 'Critical')
            $stepCooldown = ($steps - $prevStep) -ge [int]$Config.WarnCooldownSteps
            $invCooldown = ($InvocationNum - $prevInv) -ge [int]$Config.WarnCooldownInvocations
            if ($escalated -or $stepCooldown -or $invCooldown) {
                $shouldNotify = $true
            }
        }
    }

    return [ordered]@{
        Severity     = $severity
        Triggered    = ($severity -ne 'Normal')
        ShouldNotify = $shouldNotify
        Reasons      = @($reasons.ToArray())
    }
}

function Format-CompactHandoffMarkdown {
    <#
    .SYNOPSIS
        Renders a secret-scrubbed compact context digest and drop-in rollover prompt.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [string]$ConversationId,
        [AllowNull()]
        [string]$WorkspacePath,
        [Parameter(Mandatory = $true)]
        $HostTelemetry,
        [Parameter(Mandatory = $true)]
        $TranscriptMetrics,
        [Parameter(Mandatory = $true)]
        $Evaluation,
        [Parameter(Mandatory = $true)]
        $GitSummary,
        [Parameter(Mandatory = $true)]
        $Config,
        [AllowNull()]
        [string]$LastUserInput = '',
        [string]$RolloverScriptPath = './.agents/skills/auto-compact-guard/scripts/Invoke-ConversationRollover.ps1'
    )
    $nowIso = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $reasonsStr = if ($Evaluation.Reasons.Count -gt 0) { $Evaluation.Reasons -join '; ' } else { 'periodic idle checkpoint' }

    $userListMd = if ($TranscriptMetrics.RecentUserRequests.Count -gt 0) {
        ($TranscriptMetrics.RecentUserRequests | ForEach-Object { "- $_" }) -join "`n"
    } elseif (-not [string]::IsNullOrWhiteSpace($LastUserInput)) {
        '- ' + (Format-UserRequestSnippet -RawContent $LastUserInput)
    } else {
        '- (no prior user requests captured)'
    }

    $actionListMd = if ($TranscriptMetrics.RecentModelActions.Count -gt 0) {
        ($TranscriptMetrics.RecentModelActions | ForEach-Object { "- $_" }) -join "`n"
    } else {
        '- (none)'
    }

    $gitBlock = if ($GitSummary.IsGitRepo) {
        $dirtyLines = if ($GitSummary.DirtyCount -gt 0) {
            ($GitSummary.DirtyFiles | ForEach-Object { "  - ``$_``" }) -join "`n"
        } else {
            '  - clean working tree'
        }
        "- Branch: ``$($GitSummary.Branch)`` @ ``$($GitSummary.HeadShort)`` (dirty files: $($GitSummary.DirtyCount))`n$dirtyLines"
    } else {
        "- Workspace: ``$(Protect-RedactedText -Text $WorkspacePath -MaxLength 160 -SingleLine)``"
    }

    $latestTask = if ($TranscriptMetrics.RecentUserRequests.Count -gt 0) {
        $TranscriptMetrics.RecentUserRequests[$TranscriptMetrics.RecentUserRequests.Count - 1]
    } elseif (-not [string]::IsNullOrWhiteSpace($LastUserInput)) {
        Format-UserRequestSnippet -RawContent $LastUserInput
    } else {
        'Continue active workspace milestone cleanly.'
    }

    $md = @"
# Auto-Compact Session Handoff

- **Generated (UTC)**: $nowIso
- **Conversation ID**: ``$ConversationId``
- **Severity**: **$($Evaluation.Severity)** ($reasonsStr)
- **Resource Profile**: ``$($Config.Tier)`` (Free RAM: $($HostTelemetry.FreeRamGB) GB / $($HostTelemetry.TotalRamGB) GB, ``language_server``: $($HostTelemetry.LanguageServerMB) MB)
- **Context Telemetry**: tokens=$($TranscriptMetrics.LatestContextTokens) (input=$($TranscriptMetrics.InputTokens), cache=$($TranscriptMetrics.CacheReadTokens), output=$($TranscriptMetrics.OutputTokens)), steps=$($TranscriptMetrics.StepCount), ``transcript.jsonl``=$($TranscriptMetrics.TranscriptMB) MB, ``transcript_full.jsonl``=$($TranscriptMetrics.TranscriptFullMB) MB

## Repository State
$gitBlock

## Recent User Requests
$userListMd

## Latest Agent Actions
$actionListMd

## Ready-to-Use Continuation Prompt
Run ``/compact`` in Antigravity chat, OR start a fresh compacted session with:
``````powershell
powershell -NoProfile -ExecutionPolicy Bypass -File $RolloverScriptPath -ArchiveCurrent
``````

Suggested seed summary for the fresh session:
> Resuming compacted session ``$ConversationId`` (Git ``$($GitSummary.Branch)@$($GitSummary.HeadShort)``, FreeRAM=$($HostTelemetry.FreeRamGB) GB). Latest user task: $latestTask. Recent actions: $($TranscriptMetrics.RecentModelActions -join ' | ').
"@
    return $md
}

function Resolve-SafeStateDirectory {
    param(
        [AllowNull()]
        [string]$ArtifactDirectoryPath,
        [AllowNull()]
        [string]$StateDirOverride,
        [AllowNull()]
        [string]$ConversationId
    )
    if (-not [string]::IsNullOrWhiteSpace($StateDirOverride)) {
        $candidate = $StateDirOverride
    } elseif (-not [string]::IsNullOrWhiteSpace($ArtifactDirectoryPath)) {
        $candidate = Join-Path $ArtifactDirectoryPath 'autocompact'
    } else {
        $safeConv = if ([string]::IsNullOrWhiteSpace($ConversationId)) { 'default' } else { ($ConversationId -replace '[^A-Za-z0-9\-_]', '_') }
        $base = if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
            Join-Path $env:LOCALAPPDATA 'AgentOctopus\autocompact'
        } else {
            Join-Path ([System.IO.Path]::GetTempPath()) 'agentoctopus-autocompact'
        }
        $candidate = Join-Path $base $safeConv
    }
    if (-not (Test-SafeNonSymlinkPath -Path $candidate -AllowNonExistent)) {
        throw "Refused unsafe or symlinked state directory: $candidate"
    }
    return [System.IO.Path]::GetFullPath($candidate)
}

function Read-JsonFileOrNull {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path)) {
        return $null
    }
    if (-not (Test-SafeNonSymlinkPath -Path $Path)) {
        return $null
    }
    try {
        $raw = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
        $obj = $raw | ConvertFrom-Json
        $ht = @{}
        foreach ($prop in $obj.PSObject.Properties) {
            $ht[$prop.Name] = $prop.Value
        }
        return $ht
    } catch {
        return $null
    }
}

function Save-AutoCompactArtifacts {
    param(
        [Parameter(Mandatory = $true)]
        [string]$StateDirectory,
        [Parameter(Mandatory = $true)]
        [string]$ConversationId,
        [AllowNull()]
        [string]$WorkspacePath,
        [Parameter(Mandatory = $true)]
        $HostTelemetry,
        [Parameter(Mandatory = $true)]
        $TranscriptMetrics,
        [Parameter(Mandatory = $true)]
        $Evaluation,
        [Parameter(Mandatory = $true)]
        $GitSummary,
        [Parameter(Mandatory = $true)]
        $Config,
        [AllowNull()]
        [string]$LastUserInput = '',
        [switch]$MarkWarned,
        [int]$InvocationNum = 0,
        [hashtable]$PreviousState = $null
    )
    $handoffPath = Join-Path $StateDirectory 'auto_compact_handoff.md'
    $checkpointPath = Join-Path $StateDirectory 'auto_compact_checkpoint.json'
    $statePath = Join-Path $StateDirectory 'auto_compact_state.json'

    $md = Format-CompactHandoffMarkdown `
        -ConversationId $ConversationId `
        -WorkspacePath $WorkspacePath `
        -HostTelemetry $HostTelemetry `
        -TranscriptMetrics $TranscriptMetrics `
        -Evaluation $Evaluation `
        -GitSummary $GitSummary `
        -Config $Config `
        -LastUserInput $LastUserInput
    Write-Utf8NoBomFile -Path $handoffPath -Content $md

    $checkpoint = [ordered]@{
        generatedUtc       = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        conversationId     = $ConversationId
        workspacePath      = $WorkspacePath
        severity           = $Evaluation.Severity
        reasons            = $Evaluation.Reasons
        resourceTier       = $Config.Tier
        freeRamGB          = $HostTelemetry.FreeRamGB
        totalRamGB         = $HostTelemetry.TotalRamGB
        languageServerMB   = $HostTelemetry.LanguageServerMB
        contextTokens      = $TranscriptMetrics.LatestContextTokens
        stepCount          = $TranscriptMetrics.StepCount
        transcriptMB       = $TranscriptMetrics.TranscriptMB
        transcriptFullMB   = $TranscriptMetrics.TranscriptFullMB
        gitBranch          = $GitSummary.Branch
        gitHead            = $GitSummary.HeadShort
        gitDirtyCount      = $GitSummary.DirtyCount
        recentUserRequests = $TranscriptMetrics.RecentUserRequests
        recentModelActions = $TranscriptMetrics.RecentModelActions
        handoffMarkdown    = $handoffPath
    }
    Write-Utf8NoBomFile -Path $checkpointPath -Content (ConvertTo-CompactJson -InputObject $checkpoint -Pretty)

    $nextState = [ordered]@{
        conversationId       = $ConversationId
        lastCheckpointStep   = [int]$TranscriptMetrics.StepCount
        lastCheckpointUtc    = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        lastWarnSeverity     = if ($MarkWarned) { $Evaluation.Severity } else { [string](Get-SafeProp $PreviousState 'lastWarnSeverity' '') }
        lastWarnStep         = if ($MarkWarned) { [int]$TranscriptMetrics.StepCount } else { [int](Get-SafeProp $PreviousState 'lastWarnStep' 0) }
        lastWarnInvocation   = if ($MarkWarned) { [int]$InvocationNum } else { [int](Get-SafeProp $PreviousState 'lastWarnInvocation' 0) }
        handoffPath          = $handoffPath
        checkpointPath       = $checkpointPath
    }
    Write-Utf8NoBomFile -Path $statePath -Content (ConvertTo-CompactJson -InputObject $nextState -Pretty)

    return [ordered]@{
        HandoffPath    = $handoffPath
        CheckpointPath = $checkpointPath
        StatePath      = $statePath
    }
}

function Invoke-AntigravityHookPayload {
    <#
    .SYNOPSIS
        Handles Antigravity PreInvocation and Stop hook JSON payloads deterministically.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [string]$RawInputJson,
        [string]$StateDirOverride = '',
        [hashtable]$MockTelemetry = $null,
        [hashtable]$ConfigOverrides = $null
    )
    if ([string]::IsNullOrWhiteSpace($RawInputJson)) {
        return '{}'
    }
    try {
        $payload = $RawInputJson | ConvertFrom-Json
    } catch {
        # Never block or fail-crash a non-PreToolUse lifecycle turn on malformed probe input.
        return '{}'
    }

    $eventName = [string](Get-SafeProp $payload 'hookEventName' '')
    if ($eventName -notin @('PreInvocation', 'Stop')) {
        return '{}'
    }

    $convId = [string](Get-SafeProp $payload 'conversationId' 'unknown')
    if ([string]::IsNullOrWhiteSpace($convId)) { $convId = 'unknown' }
    $transcriptPath = [string](Get-SafeProp $payload 'transcriptPath' '')
    $artifactDir = [string](Get-SafeProp $payload 'artifactDirectoryPath' '')
    $lastUserInput = [string](Get-SafeProp $payload 'lastUserInput' '')
    $rawInv = Get-SafeProp $payload 'invocationNum' 0
    $invNum = if ($null -ne $rawInv) { [int]$rawInv } else { 0 }
    $rawCwd = [string](Get-SafeProp $payload 'cwd' '')
    $rawWorkspaces = @(Get-SafeProp $payload 'workspacePaths' @())
    $workspacePath = if (-not [string]::IsNullOrWhiteSpace($rawCwd)) {
        $rawCwd
    } elseif ($rawWorkspaces.Count -gt 0 -and -not [string]::IsNullOrWhiteSpace([string]$rawWorkspaces[0])) {
        [string]$rawWorkspaces[0]
    } else {
        '.'
    }

    $telemetry = Get-HostTelemetry -MockTelemetry $MockTelemetry
    $config = Get-AdaptiveAutoCompactConfig -TotalRamGB $telemetry.TotalRamGB -Overrides $ConfigOverrides
    $metrics = Read-BoundedTranscriptMetrics -TranscriptPath $transcriptPath

    try {
        $stateDir = Resolve-SafeStateDirectory -ArtifactDirectoryPath $artifactDir -StateDirOverride $StateDirOverride -ConversationId $convId
    } catch {
        return '{}'
    }

    $statePath = Join-Path $stateDir 'auto_compact_state.json'
    $prevState = Read-JsonFileOrNull -Path $statePath
    $eval = Test-CompactionTrigger `
        -HostTelemetry $telemetry `
        -TranscriptMetrics $metrics `
        -Config $config `
        -InvocationNum $invNum `
        -PreviousState $prevState

    if ($eventName -eq 'Stop') {
        $rawFullyIdle = Get-SafeProp $payload 'fullyIdle' $true
        $fullyIdle = if ($null -ne $rawFullyIdle) { [bool]$rawFullyIdle } else { $true }
        $prevCpStep = [int](Get-SafeProp $prevState 'lastCheckpointStep' -1)
        $shouldSaveOnStop = $fullyIdle -and (
            $eval.Triggered -or
            ($metrics.StepCount -ge [int]$config.CheckpointMinSteps -and $metrics.StepCount -ne $prevCpStep)
        )
        if ($shouldSaveOnStop) {
            $git = Get-GitWorkspaceSummary -WorkspacePath $workspacePath
            [void](Save-AutoCompactArtifacts `
                -StateDirectory $stateDir `
                -ConversationId $convId `
                -WorkspacePath $workspacePath `
                -HostTelemetry $telemetry `
                -TranscriptMetrics $metrics `
                -Evaluation $eval `
                -GitSummary $git `
                -Config $config `
                -LastUserInput $lastUserInput `
                -InvocationNum $invNum `
                -PreviousState $prevState)
        }
        return '{}'
    }

    # PreInvocation handling: save updated handoff when triggered; inject concise alert only when cooldown permits.
    if (-not $eval.Triggered) {
        return '{}'
    }

    $gitSummary = Get-GitWorkspaceSummary -WorkspacePath $workspacePath
    $saved = Save-AutoCompactArtifacts `
        -StateDirectory $stateDir `
        -ConversationId $convId `
        -WorkspacePath $workspacePath `
        -HostTelemetry $telemetry `
        -TranscriptMetrics $metrics `
        -Evaluation $eval `
        -GitSummary $gitSummary `
        -Config $config `
        -LastUserInput $lastUserInput `
        -MarkWarned:$eval.ShouldNotify `
        -InvocationNum $invNum `
        -PreviousState $prevState

    if (-not $eval.ShouldNotify) {
        return '{}'
    }

    $reasonsSummary = $eval.Reasons -join '; '
    $userMd = "**[Auto-Compact Guard ($($eval.Severity))]** $reasonsSummary. Fresh handoff written to ``$($saved.HandoffPath)``. Run ``/compact`` or ``powershell -NoProfile -ExecutionPolicy Bypass -File .\.agents\skills\auto-compact-guard\scripts\Invoke-ConversationRollover.ps1 -ArchiveCurrent``."
    $sysMsg = "AUTO-COMPACT GUARD ($($eval.Severity)): $reasonsSummary. Compact digest saved to $($saved.HandoffPath). Finish the current step cleanly without starting heavy builds or spawning parallel subagents, then recommend /compact or Invoke-ConversationRollover.ps1."

    $responseObj = [ordered]@{
        injectSteps = @(
            [ordered]@{
                systemMessage = [ordered]@{
                    systemMessage = $sysMsg
                    metadata      = [ordered]@{
                        user_markdown = $userMd
                    }
                }
            }
        )
    }
    return ConvertTo-CompactJson -InputObject $responseObj -Depth 10
}

function Invoke-ConversationRollover {
    <#
    .SYNOPSIS
        Creates a fresh compacted Antigravity conversation via ConversationService using saved handoff context.
    #>
    param(
        [string]$HandoffPath = '',
        [string]$Task = '',
        [string]$Title = '',
        [string]$Model = 'flash',
        [string[]]$Tags = @('auto-compacted'),
        [string]$LsAddress = $env:ANTIGRAVITY_LS_ADDRESS,
        [string]$CsrfToken = $env:ANTIGRAVITY_CSRF_TOKEN,
        [string]$ConversationId = $env:ANTIGRAVITY_CONVERSATION_ID,
        [string]$ProjectId = $env:ANTIGRAVITY_PROJECT_ID,
        [string]$WorkspacePath = '.',
        [switch]$ArchiveCurrent,
        [switch]$PinNew,
        [switch]$DryRun
    )

    $digestText = ''
    $resolvedHandoff = $HandoffPath
    if ([string]::IsNullOrWhiteSpace($resolvedHandoff) -and -not [string]::IsNullOrWhiteSpace($ConversationId)) {
        $candidates = [System.Collections.Generic.List[string]]::new()
        if (-not [string]::IsNullOrWhiteSpace($env:ANTIGRAVITY_APP_DATA_DIR)) {
            $candidates.Add((Join-Path $env:ANTIGRAVITY_APP_DATA_DIR "brain\$ConversationId\autocompact\auto_compact_handoff.md"))
        }
        if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
            foreach ($dirName in @('antigravity', 'antigravity-ide', 'antigravity-cli')) {
                $candidates.Add((Join-Path $env:USERPROFILE ".gemini\$dirName\brain\$ConversationId\autocompact\auto_compact_handoff.md"))
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
            $safeConv = ($ConversationId -replace '[^A-Za-z0-9\-_]', '_')
            $candidates.Add((Join-Path $env:LOCALAPPDATA "AgentOctopus\autocompact\$safeConv\auto_compact_handoff.md"))
        }
        foreach ($cand in $candidates) {
            if ((Test-Path -LiteralPath $cand) -and (Test-SafeNonSymlinkPath -Path $cand)) {
                $resolvedHandoff = $cand
                break
            }
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($resolvedHandoff)) {
        if (-not (Test-SafeNonSymlinkPath -Path $resolvedHandoff)) {
            throw "Refused unsafe or symlinked handoff file: $resolvedHandoff"
        }
        $digestText = [System.IO.File]::ReadAllText($resolvedHandoff, [System.Text.Encoding]::UTF8)
    } else {
        # Fallback: generate live workspace + optional local transcript snapshot right now.
        $telemetry = Get-HostTelemetry
        $cfg = Get-AdaptiveAutoCompactConfig -TotalRamGB $telemetry.TotalRamGB
        $git = Get-GitWorkspaceSummary -WorkspacePath $WorkspacePath
        $liveTranscript = ''
        if (-not [string]::IsNullOrWhiteSpace($env:ANTIGRAVITY_APP_DATA_DIR) -and -not [string]::IsNullOrWhiteSpace($ConversationId)) {
            $tp = Join-Path $env:ANTIGRAVITY_APP_DATA_DIR "brain\$ConversationId\.system_generated\logs\transcript.jsonl"
            if (Test-Path -LiteralPath $tp) { $liveTranscript = $tp }
        }
        $metrics = Read-BoundedTranscriptMetrics -TranscriptPath $liveTranscript
        $eval = Test-CompactionTrigger -HostTelemetry $telemetry -TranscriptMetrics $metrics -Config $cfg
        $digestText = Format-CompactHandoffMarkdown `
            -ConversationId $(if ($ConversationId) { $ConversationId } else { 'manual' }) `
            -WorkspacePath (Resolve-Path -LiteralPath $WorkspacePath).Path `
            -HostTelemetry $telemetry `
            -TranscriptMetrics $metrics `
            -Evaluation $eval `
            -GitSummary $git `
            -Config $cfg `
            -LastUserInput $Task
    }

    $scrubbedDigest = Protect-RedactedText -Text $digestText -MaxLength 6000
    $promptParts = [System.Collections.Generic.List[string]]::new()
    if (-not [string]::IsNullOrWhiteSpace($Task)) {
        $promptParts.Add("Next task: $(Protect-RedactedText -Text $Task -MaxLength 1500)")
    }
    $promptParts.Add("Continuing from compacted context handoff below:`n`n$scrubbedDigest")
    $combinedPrompt = ($promptParts -join "`n`n")

    $resolvedTitle = if (-not [string]::IsNullOrWhiteSpace($Title)) {
        $Title
    } elseif (-not [string]::IsNullOrWhiteSpace($Task)) {
        "Compact Handoff: $(Protect-RedactedText -Text $Task -MaxLength 60 -SingleLine)"
    } else {
        "Compact Handoff ($(Get-Date -Format 'yyyy-MM-dd HH:mm'))"
    }

    $createBody = [ordered]@{
        title  = $resolvedTitle
        model  = $Model
        tags   = @($Tags)
        prompt = @(
            [ordered]@{
                text = $combinedPrompt
            }
        )
    }
    if (-not [string]::IsNullOrWhiteSpace($ProjectId)) {
        $createBody.projectId = $ProjectId
    }

    if ($DryRun) {
        return [ordered]@{
            dryRun         = $true
            createRequest  = $createBody
            archiveCurrent = [bool]$ArchiveCurrent
            sourceId       = $ConversationId
            handoffUsed    = $resolvedHandoff
        }
    }

    if ([string]::IsNullOrWhiteSpace($LsAddress) -or [string]::IsNullOrWhiteSpace($CsrfToken)) {
        throw "ANTIGRAVITY_LS_ADDRESS and ANTIGRAVITY_CSRF_TOKEN are required for ConversationService calls (use -DryRun outside an Antigravity session)."
    }
    if ($LsAddress -notmatch '^[A-Za-z0-9.\-:\[\]]+:\d{1,5}$') {
        throw "Invalid LsAddress format (expected host:port): $LsAddress"
    }

    $headers = @{
        'Content-Type'             = 'application/json'
        'Connect-Protocol-Version' = '1'
        'x-antigravity-csrf-token' = $CsrfToken
    }
    $baseUri = "http://$LsAddress/product.v1.ConversationService"
    $createJson = ConvertTo-CompactJson -InputObject $createBody -Depth 10
    $createdResp = Invoke-RestMethod `
        -Method Post `
        -Uri "$baseUri/CreateConversation" `
        -Headers $headers `
        -Body ([System.Text.Encoding]::UTF8.GetBytes($createJson)) `
        -TimeoutSec 15

    $convObj = Get-SafeProp $createdResp 'conversation' $null
    $newConvId = [string](Get-SafeProp $convObj 'id' '')

    if ($PinNew -and -not [string]::IsNullOrWhiteSpace($newConvId)) {
        $pinJson = ConvertTo-CompactJson -InputObject ([ordered]@{
            conversationId = $newConvId
            annotations    = [ordered]@{ pinned = $true }
        }) -Depth 6
        [void](Invoke-RestMethod -Method Post -Uri "$baseUri/UpdateConversation" -Headers $headers -Body ([System.Text.Encoding]::UTF8.GetBytes($pinJson)) -TimeoutSec 10)
    }

    $archivedSource = $false
    if ($ArchiveCurrent -and -not [string]::IsNullOrWhiteSpace($ConversationId) -and $ConversationId -ne $newConvId) {
        $archJson = ConvertTo-CompactJson -InputObject ([ordered]@{
            conversationId = $ConversationId
            annotations    = [ordered]@{
                archived = $true
                tags     = @('compacted-source')
            }
        }) -Depth 6
        [void](Invoke-RestMethod -Method Post -Uri "$baseUri/UpdateConversation" -Headers $headers -Body ([System.Text.Encoding]::UTF8.GetBytes($archJson)) -TimeoutSec 10)
        $archivedSource = $true
    }

    return [ordered]@{
        dryRun            = $false
        newConversationId = $newConvId
        title             = $resolvedTitle
        archivedSource    = $archivedSource
        sourceId          = $ConversationId
        handoffUsed       = $resolvedHandoff
    }
}

Export-ModuleMember -Function @(
    'ConvertTo-CompactJson',
    'Write-Utf8NoBomFile',
    'Test-SafeNonSymlinkPath',
    'Protect-RedactedText',
    'Get-HostTelemetry',
    'Get-AdaptiveAutoCompactConfig',
    'Read-BoundedTranscriptMetrics',
    'Get-GitWorkspaceSummary',
    'Test-CompactionTrigger',
    'Format-CompactHandoffMarkdown',
    'Save-AutoCompactArtifacts',
    'Invoke-AntigravityHookPayload',
    'Invoke-ConversationRollover'
)
