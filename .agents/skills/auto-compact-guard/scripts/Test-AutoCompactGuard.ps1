$ErrorActionPreference = 'Stop'

$modulePath = Join-Path $PSScriptRoot 'AutoCompactLib.psm1'
Import-Module -Name $modulePath -Force

$passed = 0
$failed = 0

function Assert-True {
    param([bool]$Condition, [string]$Name)
    if ($Condition) {
        Write-Host "[PASS] $Name" -ForegroundColor Green
        $script:passed++
    } else {
        Write-Host "[FAIL] $Name" -ForegroundColor Red
        $script:failed++
    }
}

# 1. PowerShell AST syntax verification across all scripts in auto-compact-guard
foreach ($psFile in @(
    (Join-Path $PSScriptRoot 'AutoCompactLib.psm1'),
    (Join-Path $PSScriptRoot 'Invoke-AutoCompactHook.ps1'),
    (Join-Path $PSScriptRoot 'Invoke-ConversationRollover.ps1'),
    $MyInvocation.MyCommand.Path
)) {
    $tokens = $null
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($psFile, [ref]$tokens, [ref]$errors)
    Assert-True ($errors.Count -eq 0) "AST syntax clean: $(Split-Path -Leaf $psFile)"
}

# 2. Adaptive resource profile tiers
$cfg8 = Get-AdaptiveAutoCompactConfig -TotalRamGB 7.89
$cfg16 = Get-AdaptiveAutoCompactConfig -TotalRamGB 16.0
$cfg64 = Get-AdaptiveAutoCompactConfig -TotalRamGB 64.0
Assert-True ($cfg8.Tier -eq 'low_ram_8gb' -and $cfg8.MaxContextTokens -eq 85000 -and $cfg8.MinFreeRamGB -eq 1.50) 'Adaptive profile 8 GB tier'
Assert-True ($cfg16.Tier -eq 'medium_16gb' -and $cfg16.MaxContextTokens -gt $cfg8.MaxContextTokens) 'Adaptive profile 16 GB tier'
Assert-True ($cfg64.Tier -eq 'high_ram' -and $cfg64.MaxContextTokens -gt $cfg16.MaxContextTokens) 'Adaptive profile 64 GB tier'

# 3. Secret scrubbing verification
$rawSecretText = "Header Authorization: Bearer supersecrettoken12345 and ghp_AbCdEfGhIjKlMnOpQrStUvWxYz123456 + sk-ant-api03-secretvalue123456 + AIzaSyDummyKeyValue1234567890abc + x-antigravity-csrf-token=abcd1234efgh5678"
$redacted = Protect-RedactedText -Text $rawSecretText -MaxLength 500 -SingleLine
Assert-True (
    $redacted -notmatch 'supersecrettoken12345' -and
    $redacted -notmatch 'ghp_AbCd' -and
    $redacted -notmatch 'sk-ant-api03' -and
    $redacted -notmatch 'AIzaSyDummy' -and
    $redacted -notmatch 'abcd1234efgh5678' -and
    $redacted -match '\[REDACTED_'
) 'Secret redaction scrubs Bearer, GitHub PAT, OpenAI/Anthropic key, Google API key, CSRF token'

# Setup isolated temporary test sandbox
$tmpRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("ao_autocompact_test_" + [Guid]::NewGuid().ToString('N'))
[void][System.IO.Directory]::CreateDirectory($tmpRoot)

try {
    $transcriptSmall = Join-Path $tmpRoot 'transcript_small.jsonl'
    $utf8 = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText($transcriptSmall, (@(
        '{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","content":"<USER_REQUEST>\nFix parser bounds check\n</USER_REQUEST>"}'
        '{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","model":"gemini-4","input_tokens":12000,"cache_read_tokens":4000,"output_tokens":500,"tool_calls":[{"name":"read_file"}]}'
    ) -join "`n") + "`n", $utf8)

    # 4. Negative benign control: low FreeRAM alone with tiny fresh transcript does NOT fire alert
    $stateSmall = Join-Path $tmpRoot 'state_small'
    $payloadSmall = ConvertTo-CompactJson ([ordered]@{
        hookEventName         = 'PreInvocation'
        conversationId        = 'conv-small'
        transcriptPath        = $transcriptSmall
        artifactDirectoryPath = $stateSmall
        invocationNum         = 2
        cwd                   = '.'
    })
    $outSmall = Invoke-AntigravityHookPayload -RawInputJson $payloadSmall -MockTelemetry @{ FreeRamGB = 0.73; TotalRamGB = 7.89; LanguageServerMB = 420.0 }
    Assert-True ($outSmall -eq '{}') 'Benign small context stays quiet even with FreeRAM 0.73 GB'

    # 5. Positive trigger: bloated context tokens + secret in transcript triggers Warning, saves redacted handoff, respects PreInvocation schema
    $transcriptBig = Join-Path $tmpRoot 'transcript_big.jsonl'
    $linesBig = [System.Collections.Generic.List[string]]::new()
    for ($i = 0; $i -lt 60; $i++) {
        $linesBig.Add("{`"step_index`":$i,`"source`":`"USER_EXPLICIT`",`"type`":`"USER_INPUT`",`"content`":`"<USER_REQUEST>\nTask $i token=ghp_1234567890abcdef12345678\n</USER_REQUEST>`"}")
    }
    $linesBig.Add('{"step_index":60,"source":"MODEL","type":"PLANNER_RESPONSE","model":"gemini-4","input_tokens":72000,"cache_read_tokens":20000,"output_tokens":1500,"tool_calls":[{"name":"run_command"},{"name":"edit_file"}]}')
    [System.IO.File]::WriteAllText($transcriptBig, ($linesBig -join "`n") + "`n", $utf8)

    $artDirBig = Join-Path $tmpRoot 'artifacts_big'
    $payloadBig = ConvertTo-CompactJson ([ordered]@{
        hookEventName         = 'PreInvocation'
        conversationId        = 'conv-big-1'
        transcriptPath        = $transcriptBig
        artifactDirectoryPath = $artDirBig
        invocationNum         = 10
        cwd                   = '.'
    })
    $outBigRaw = Invoke-AntigravityHookPayload -RawInputJson $payloadBig -MockTelemetry @{ FreeRamGB = 1.20; TotalRamGB = 7.89; LanguageServerMB = 1150.0 }
    $outBigObj = $outBigRaw | ConvertFrom-Json
    $injectedText = $outBigObj.injectSteps[0].systemMessage.systemMessage
    $userMarkdown = $outBigObj.injectSteps[0].systemMessage.metadata.user_markdown
    $handoffFile = Join-Path $artDirBig 'autocompact\auto_compact_handoff.md'
    Assert-True (
        $outBigObj.injectSteps.Count -eq 1 -and
        $injectedText -match 'AUTO-COMPACT GUARD \(Warning\)' -and
        $userMarkdown -match 'Auto-Compact Guard' -and
        (Test-Path -LiteralPath $handoffFile)
    ) 'Bloated session triggers PreInvocation injectSteps warning and writes auto_compact_handoff.md'

    $handoffBody = [System.IO.File]::ReadAllText($handoffFile, $utf8)
    Assert-True ($handoffBody -notmatch 'ghp_1234567890abcdef' -and $handoffBody -match '\[REDACTED_KEY\]') 'Saved auto_compact_handoff.md scrubs secrets'

    # 6. Cooldown suppression: next invocation at same step returns {}
    $payloadBig2 = ConvertTo-CompactJson ([ordered]@{
        hookEventName         = 'PreInvocation'
        conversationId        = 'conv-big-1'
        transcriptPath        = $transcriptBig
        artifactDirectoryPath = $artDirBig
        invocationNum         = 11
        cwd                   = '.'
    })
    $outCooldown = Invoke-AntigravityHookPayload -RawInputJson $payloadBig2 -MockTelemetry @{ FreeRamGB = 1.20; TotalRamGB = 7.89; LanguageServerMB = 1150.0 }
    Assert-True ($outCooldown -eq '{}') 'Cooldown suppresses repeat Warning within WarnCooldownSteps/Invocations'

    # 7. Severity escalation (Warning -> Critical) breaks cooldown cleanly
    $outEscalatedRaw = Invoke-AntigravityHookPayload -RawInputJson $payloadBig2 -MockTelemetry @{ FreeRamGB = 0.35; TotalRamGB = 7.89; LanguageServerMB = 1750.0 }
    $outEscalated = $outEscalatedRaw | ConvertFrom-Json
    Assert-True ($outEscalated.injectSteps[0].systemMessage.systemMessage -match 'AUTO-COMPACT GUARD \(Critical\)') 'Severity escalation Warning -> Critical breaks cooldown cleanly'

    # 8. Stop hook silently updates checkpoint and returns {}
    $stopArtDir = Join-Path $tmpRoot 'artifacts_stop'
    $payloadStop = ConvertTo-CompactJson ([ordered]@{
        hookEventName         = 'Stop'
        conversationId        = 'conv-stop-1'
        transcriptPath        = $transcriptBig
        artifactDirectoryPath = $stopArtDir
        fullyIdle             = $true
        terminationReason     = 'NO_TOOL_CALL'
        cwd                   = '.'
    })
    $outStop = Invoke-AntigravityHookPayload -RawInputJson $payloadStop -MockTelemetry @{ FreeRamGB = 3.5; TotalRamGB = 16.0; LanguageServerMB = 500.0 }
    Assert-True ($outStop -eq '{}' -and (Test-Path -LiteralPath (Join-Path $stopArtDir 'autocompact\auto_compact_handoff.md'))) 'Stop hook returns {} and writes silent handoff checkpoint'

    # 9. Fail-closed NTFS Junction / ReparsePoint guard test
    $realDir = Join-Path $tmpRoot 'real_target'
    $juncDir = Join-Path $tmpRoot 'junction_link'
    [void][System.IO.Directory]::CreateDirectory($realDir)
    cmd /c mklink /J "`"$juncDir`"" "`"$realDir`"" | Out-Null
    Assert-True (-not (Test-SafeNonSymlinkPath -Path (Join-Path $juncDir 'file.json') -AllowNonExistent)) 'Fail-closed guard rejects NTFS junction reparse point paths'

    # 10. Real cmd /c stdin pipe invocation test of Invoke-AutoCompactHook.ps1 (matches Antigravity hooks.json contract)
    $hookScript = Join-Path $PSScriptRoot 'Invoke-AutoCompactHook.ps1'
    $probeJson = ConvertTo-CompactJson ([ordered]@{
        hookEventName  = 'Stop'
        conversationId = 'conv-cmd-pipe'
        cwd            = '.'
    })
    $probePath = Join-Path $tmpRoot 'stdin_probe.json'
    [System.IO.File]::WriteAllText($probePath, $probeJson, $utf8)
    $cmdOut = cmd /c "type `"$probePath`" | powershell -NoProfile -ExecutionPolicy Bypass -File `"$hookScript`""
    Assert-True ($LASTEXITCODE -eq 0 -and ([string]$cmdOut).Trim() -eq '{}') 'cmd /c stdin pipe to Invoke-AutoCompactHook.ps1 exits 0 and emits valid {}'

    # 11. Rollover dry-run + live HttpListener loopback test verifying ConversationService contract
    $dry = Invoke-ConversationRollover -HandoffPath $handoffFile -Task 'Continue milestone cleanly' -DryRun
    Assert-True ($dry.dryRun -eq $true -and $dry.createRequest.model -eq 'flash' -and $dry.createRequest.prompt[0].text -match 'Continuing from compacted context handoff') 'Invoke-ConversationRollover -DryRun constructs valid CreateConversation payload'

    $listener = [System.Net.HttpListener]::new()
    $port = 49152 + ([Math]::Abs([Guid]::NewGuid().GetHashCode()) % 10000)
    $prefix = "http://127.0.0.1:$port/"
    $listener.Prefixes.Add($prefix)
    $listener.Start()
    try {
        $psJob = Start-Job -ScriptBlock {
            param($modPath, $addr, $hFile)
            Import-Module $modPath -Force
            Invoke-ConversationRollover `
                -HandoffPath $hFile `
                -Task 'Verify loop test' `
                -LsAddress $addr `
                -CsrfToken 'test-csrf-token-123' `
                -ConversationId 'old-conv-1' `
                -ProjectId 'proj-1' `
                -ArchiveCurrent `
                -PinNew
        } -ArgumentList $modulePath, "127.0.0.1:$port", $handoffFile

        $requests = @()
        for ($r = 0; $r -lt 3; $r++) {
            $ctxTask = $listener.GetContextAsync()
            if (-not $ctxTask.Wait(8000)) { break }
            $ctx = $ctxTask.Result
            $sr = [System.IO.StreamReader]::new($ctx.Request.InputStream, [System.Text.Encoding]::UTF8)
            $body = $sr.ReadToEnd()
            $requests += [pscustomobject]@{
                Path   = $ctx.Request.Url.AbsolutePath
                Header = $ctx.Request.Headers['x-antigravity-csrf-token']
                Proto  = $ctx.Request.Headers['Connect-Protocol-Version']
                Body   = $body
            }
            $respJson = if ($ctx.Request.Url.AbsolutePath -like '*CreateConversation') {
                '{"conversation":{"id":"new-compact-conv-99"}}'
            } else {
                '{"id":"ok"}'
            }
            $bytes = [System.Text.Encoding]::UTF8.GetBytes($respJson)
            $ctx.Response.ContentType = 'application/json'
            $ctx.Response.ContentLength64 = $bytes.Length
            $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
            $ctx.Response.OutputStream.Close()
        }

        $resRollover = Receive-Job -Job $psJob -Wait -AutoRemoveJob
        Assert-True (
            $requests.Count -eq 3 -and
            $requests[0].Path -eq '/product.v1.ConversationService/CreateConversation' -and
            $requests[0].Header -eq 'test-csrf-token-123' -and
            $requests[0].Proto -eq '1' -and
            $requests[1].Path -eq '/product.v1.ConversationService/UpdateConversation' -and
            $requests[2].Path -eq '/product.v1.ConversationService/UpdateConversation' -and
            $resRollover.newConversationId -eq 'new-compact-conv-99' -and
            $resRollover.archivedSource -eq $true
        ) 'Loopback ConversationService rollover sends CreateConversation + UpdateConversation (pin & archive) with Connect headers'
    } finally {
        $listener.Stop()
        $listener.Close()
    }
} finally {
    cmd /c rmdir /s /q "`"$tmpRoot`"" 2>$null | Out-Null
}

Write-Host "`nSummary: $passed passed, $failed failed." -ForegroundColor Cyan
if ($failed -gt 0) { exit 1 }
exit 0
