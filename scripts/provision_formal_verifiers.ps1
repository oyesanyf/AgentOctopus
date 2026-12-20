<#
.SYNOPSIS
    Idempotent Tier 1 (native Windows) and Tier 2 (Docker) formal verifier provisioner
    and health manifest emitter for AgentOctopus.

.DESCRIPTION
    Verifies and optionally provisions:
      Tier 1 (native): lean4, bend2, dafny, z3, verus, fstar
      Tier 2 (docker): kani, aeneas, rocq, isabelle

    Zero-Touch PATH invariant: never mutates global or user PATH unless -AddToUserPath
    is explicitly passed (and not -CheckOnly). Emits machine-readable status JSON at
    -StatusOut (default: logs/verifier_toolchain_status.json).
#>
[CmdletBinding()]
param(
    [ValidateSet("native", "docker", "all")]
    [string]$Tier = "all",
    [switch]$CheckOnly,
    [switch]$IncludeDockerBuild,
    [switch]$PullDocker,
    [switch]$RebuildDocker,
    [switch]$AddToUserPath,
    [string]$StatusOut = "logs/verifier_toolchain_status.json",
    [int]$ProbeTimeoutSeconds = 20
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$VerifiersRoot = Join-Path $env:LOCALAPPDATA "AgentOctopus\verifiers"
$ElanBinDir = Join-Path $env:USERPROFILE ".elan\bin"
$DotnetToolsDir = Join-Path $env:USERPROFILE ".dotnet\tools"

$PinnedLeanToolchain = "leanprover/lean4:v4.36.0"
$PinnedDafnyVersion = "4.11.0"
$PinnedZ3Version = "5.5.0"
$PinnedZ3Url = "https://github.com/Z3Prover/z3/releases/download/z3-5.5.0/z3-5.5.0-x64-win.zip"
$PinnedVerusVersion = "0.2026.12.13.c2ee748"
$PinnedVerusUrl = "https://github.com/verus-lang/verus/releases/download/release/rolling/0.2026.12.13.c2ee748/verus-0.2026.12.13.c2ee748-x86-win.zip"
$PinnedFStarTag = "v2026.12.06"
$PinnedFStarUrl = "https://github.com/FStarLang/FStar/releases/download/v2026.12.06/fstar-v2026.12.06-Windows_NT-x86_64.zip"

$PinnedBendManifest = [ordered]@{
    "bend/LAWS.bend"               = "6bfef34b3dbe23a1e3a86e48417d9380baa69750638c9e6e74003faff3fb75aa"
    "bend/Containment.bend"        = "2999659f02b079bec353cd246f5563c58c4cc72e793951924a2074026ade5145"
    "bend/PROOF.bend"              = "7db2ff967f29649e66db25e39f139289212dfe26ec86d497305e78b5cdd6c567"
    "bend/dist/containment.c"      = "78311580bd8dace491ca5d547a5289847888ed0beeb854c5ee30a2a9124733c0"
    "bend/dist/containment.mjs"    = "2825319d92a113fbc07dc281fd76509913269821ba9c509a0618faa1eada31d6"
    "bend/dist/PROOF.bendtt"       = "d4e81b68378bb9781fd0ee9653786c5d4eca3608d79399bfe43651c992a61161"
}

function Get-LowerSha256 {
    param([Parameter(Mandatory = $true)][string]$FilePath)
    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        return $null
    }
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $FilePath).Hash.ToLowerInvariant()
}

function Quote-Arg {
    param([string]$Arg)
    if ($null -eq $Arg) { return '""' }
    if ($Arg -eq "" -or $Arg -match '[\s"]') {
        $escaped = $Arg -replace '(\\*)"', '$1$1\"'
        $escaped = $escaped -replace '(\\+)$', '$1$1'
        return '"' + $escaped + '"'
    }
    return $Arg
}

function Invoke-BoundedProcess {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string[]]$Arguments = @(),
        [hashtable]$EnvOverrides = @{},
        [int]$TimeoutSeconds = 20,
        [string]$WorkingDirectory = $RepoRoot
    )

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = (($Arguments | ForEach-Object { Quote-Arg $_ }) -join " ")
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true

    foreach ($k in $EnvOverrides.Keys) {
        $psi.EnvironmentVariables[$k] = [string]$EnvOverrides[$k]
    }

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi

    try {
        if (-not $proc.Start()) {
            return [PSCustomObject]@{
                ExitCode = -1
                TimedOut = $false
                Stdout   = ""
                Stderr   = "Failed to start process"
            }
        }

        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()

        $finished = $proc.WaitForExit($TimeoutSeconds * 1000)
        if (-not $finished) {
            try {
                # Kill process tree if possible
                & taskkill.exe /PID $proc.Id /T /F 2>$null | Out-Null
            } catch {
                try { $proc.Kill() } catch {}
            }
            return [PSCustomObject]@{
                ExitCode = -1
                TimedOut = $true
                Stdout   = ""
                Stderr   = "Process timed out after ${TimeoutSeconds}s"
            }
        }

        $proc.WaitForExit()
        $stdout = $outTask.GetAwaiter().GetResult()
        $stderr = $errTask.GetAwaiter().GetResult()

        return [PSCustomObject]@{
            ExitCode = $proc.ExitCode
            TimedOut = $false
            Stdout   = $stdout
            Stderr   = $stderr
        }
    } catch {
        return [PSCustomObject]@{
            ExitCode = -1
            TimedOut = $false
            Stdout   = ""
            Stderr   = $_.Exception.Message
        }
    } finally {
        $proc.Dispose()
    }
}

function Get-FirstNonEmptyLine {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    foreach ($line in ($Text -split "`r?`n")) {
        $trimmed = $line.Trim()
        if ($trimmed.Length -gt 0) {
            return $trimmed
        }
    }
    return $null
}

function New-ProverRecord {
    param(
        [string]$TierName,
        [bool]$Provisioned,
        [string]$Path,
        [string]$Version,
        [string]$Sha256,
        [bool]$ProbeOk,
        [string]$ProbeDetail,
        [string]$DockerImage
    )
    return [ordered]@{
        tier         = $TierName
        provisioned  = $Provisioned
        path         = if ([string]::IsNullOrWhiteSpace($Path)) { $null } else { $Path }
        version      = if ([string]::IsNullOrWhiteSpace($Version)) { $null } else { $Version }
        sha256       = if ([string]::IsNullOrWhiteSpace($Sha256)) { $null } else { $Sha256.ToLowerInvariant() }
        probe_ok     = $ProbeOk
        probe_detail = $ProbeDetail
        docker_image = if ([string]::IsNullOrWhiteSpace($DockerImage)) { $null } else { $DockerImage }
    }
}

function Install-ZipArchiveFromUrl {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)][string]$DestinationDir
    )
    New-Item -ItemType Directory -Force -Path $DestinationDir | Out-Null
    $tmpZip = Join-Path ([System.IO.Path]::GetTempPath()) ("ao_verifier_" + [Guid]::NewGuid().ToString("N") + ".zip")
    try {
        Write-Host "[provision] Downloading $Url ..."
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $Url -OutFile $tmpZip -UseBasicParsing
        Expand-Archive -LiteralPath $tmpZip -DestinationPath $DestinationDir -Force
    } finally {
        if (Test-Path -LiteralPath $tmpZip) {
            Remove-Item -LiteralPath $tmpZip -Force -ErrorAction SilentlyContinue
        }
    }
}

function Find-BinaryUnderDir {
    param(
        [string]$RootDir,
        [string[]]$PreferredRelativePaths,
        [string]$BinaryName
    )
    foreach ($rel in $PreferredRelativePaths) {
        $candidate = Join-Path $RootDir $rel
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return (Resolve-Path -LiteralPath $candidate).Path
        }
    }
    if (Test-Path -LiteralPath $RootDir -PathType Container) {
        $found = Get-ChildItem -LiteralPath $RootDir -Filter $BinaryName -Recurse -File -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending |
            Select-Object -First 1
        if ($found) {
            return $found.FullName
        }
    }
    return $null
}

function Resolve-Or-Provision-Z3 {
    $z3Root = Join-Path $VerifiersRoot "z3"
    $z3Exe = Find-BinaryUnderDir -RootDir $z3Root -PreferredRelativePaths @(
        "z3-5.5.0-x64-win\bin\z3.exe"
    ) -BinaryName "z3.exe"

    if (-not $z3Exe -and -not $CheckOnly) {
        try {
            Install-ZipArchiveFromUrl -Url $PinnedZ3Url -DestinationDir $z3Root
            $z3Exe = Find-BinaryUnderDir -RootDir $z3Root -PreferredRelativePaths @(
                "z3-5.5.0-x64-win\bin\z3.exe"
            ) -BinaryName "z3.exe"
        } catch {
            return [PSCustomObject]@{
                Path   = $null
                Record = (New-ProverRecord -TierName "native" -Provisioned $false -Path $null -Version $null -Sha256 $null -ProbeOk $false -ProbeDetail ("Z3 download/install failed: " + $_.Exception.Message) -DockerImage $null)
            }
        }
    }

    if (-not $z3Exe) {
        return [PSCustomObject]@{
            Path   = $null
            Record = (New-ProverRecord -TierName "native" -Provisioned $false -Path $null -Version $null -Sha256 $null -ProbeOk $false -ProbeDetail "z3.exe not found under $z3Root" -DockerImage $null)
        }
    }

    $sha = Get-LowerSha256 -FilePath $z3Exe
    $res = Invoke-BoundedProcess -FilePath $z3Exe -Arguments @("--version") -TimeoutSeconds $ProbeTimeoutSeconds
    $ver = Get-FirstNonEmptyLine $res.Stdout
    if ($res.ExitCode -eq 0 -and -not $res.TimedOut -and $ver) {
        return [PSCustomObject]@{
            Path   = $z3Exe
            Record = (New-ProverRecord -TierName "native" -Provisioned $true -Path $z3Exe -Version $ver -Sha256 $sha -ProbeOk $true -ProbeDetail "z3 --version succeeded" -DockerImage $null)
        }
    }

    $errDetail = if ($res.TimedOut) { $res.Stderr } else { "z3 --version exited $($res.ExitCode): $($res.Stderr)" }
    return [PSCustomObject]@{
        Path   = $z3Exe
        Record = (New-ProverRecord -TierName "native" -Provisioned $true -Path $z3Exe -Version $ver -Sha256 $sha -ProbeOk $false -ProbeDetail $errDetail -DockerImage $null)
    }
}

function Probe-Or-Provision-Lean4 {
    $leanExe = Join-Path $ElanBinDir "lean.exe"
    $lakeExe = Join-Path $ElanBinDir "lake.exe"
    $leanCheckerExe = Join-Path $ElanBinDir "leanchecker.exe"

    if (-not (Test-Path -LiteralPath $leanExe -PathType Leaf) -and -not $CheckOnly) {
        $elanInitZip = Join-Path ([System.IO.Path]::GetTempPath()) ("elan_init_" + [Guid]::NewGuid().ToString("N") + ".zip")
        $elanTmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("elan_tmp_" + [Guid]::NewGuid().ToString("N"))
        try {
            Write-Host "[provision] Installing Lean 4 via elan ($PinnedLeanToolchain)..."
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -Uri "https://github.com/leanprover/elan/releases/latest/download/elan-x86_64-pc-windows-msvc.zip" -OutFile $elanInitZip -UseBasicParsing
            Expand-Archive -LiteralPath $elanInitZip -DestinationPath $elanTmpDir -Force
            $elanInitExe = Join-Path $elanTmpDir "elan-init.exe"
            if (Test-Path -LiteralPath $elanInitExe -PathType Leaf) {
                $installRes = Invoke-BoundedProcess -FilePath $elanInitExe -Arguments @("-y", "--no-modify-path", "--default-toolchain", $PinnedLeanToolchain) -TimeoutSeconds 180
                if ($installRes.ExitCode -ne 0) {
                    Write-Warning "elan-init exited $($installRes.ExitCode): $($installRes.Stderr)"
                }
            }
        } catch {
            return New-ProverRecord -TierName "native" -Provisioned $false -Path $null -Version $null -Sha256 $null -ProbeOk $false -ProbeDetail ("Lean 4 install failed: " + $_.Exception.Message) -DockerImage $null
        } finally {
            Remove-Item -LiteralPath $elanInitZip -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $elanTmpDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    if (-not (Test-Path -LiteralPath $leanExe -PathType Leaf)) {
        return New-ProverRecord -TierName "native" -Provisioned $false -Path $null -Version $null -Sha256 $null -ProbeOk $false -ProbeDetail "lean.exe not found at $leanExe" -DockerImage $null
    }

    $sha = Get-LowerSha256 -FilePath $leanExe
    $leanRes = Invoke-BoundedProcess -FilePath $leanExe -Arguments @("--version") -TimeoutSeconds $ProbeTimeoutSeconds
    $leanVer = Get-FirstNonEmptyLine $leanRes.Stdout

    $lakePresent = Test-Path -LiteralPath $lakeExe -PathType Leaf
    $lakeVer = $null
    $lakeOk = $false
    if ($lakePresent) {
        $lakeRes = Invoke-BoundedProcess -FilePath $lakeExe -Arguments @("--version") -TimeoutSeconds $ProbeTimeoutSeconds
        $lakeVer = Get-FirstNonEmptyLine $lakeRes.Stdout
        $lakeOk = ($lakeRes.ExitCode -eq 0 -and -not $lakeRes.TimedOut -and [bool]$lakeVer)
    }

    $checkerPresent = Test-Path -LiteralPath $leanCheckerExe -PathType Leaf
    $leanOk = ($leanRes.ExitCode -eq 0 -and -not $leanRes.TimedOut -and [bool]$leanVer)
    $allOk = ($leanOk -and $lakeOk -and $checkerPresent)

    $detailParts = @()
    $detailParts += if ($leanOk) { "lean --version ok" } else { "lean --version failed ($($leanRes.ExitCode))" }
    $detailParts += if ($lakeOk) { "lake --version ok ($lakeVer)" } elseif ($lakePresent) { "lake --version failed" } else { "lake.exe missing" }
    $detailParts += if ($checkerPresent) { "leanchecker.exe present" } else { "leanchecker.exe missing" }

    return New-ProverRecord -TierName "native" -Provisioned $true -Path $leanExe -Version $leanVer -Sha256 $sha -ProbeOk $allOk -ProbeDetail ($detailParts -join "; ") -DockerImage $null
}

function Probe-Bend2 {
    $mismatches = @()
    $verifiedCount = 0
    foreach ($relPath in $PinnedBendManifest.Keys) {
        $fullPath = Join-Path $RepoRoot ($relPath -replace '/', '\')
        if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
            $mismatches += "$relPath (missing)"
            continue
        }
        $actualHash = Get-LowerSha256 -FilePath $fullPath
        $expectedHash = $PinnedBendManifest[$relPath]
        if ($actualHash -ne $expectedHash) {
            $mismatches += "$relPath (sha256 mismatch)"
        } else {
            $verifiedCount++
        }
    }

    $bendBinCandidates = @(
        (Join-Path $VerifiersRoot "bend\bend.exe"),
        (Join-Path $env:USERPROFILE ".cargo\bin\bend.exe")
    )
    $bendCmd = Get-Command bend -ErrorAction SilentlyContinue
    if ($bendCmd -and $bendCmd.Source) {
        $bendBinCandidates += $bendCmd.Source
    }
    $bendExe = $bendBinCandidates | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -First 1

    $manifestOk = ($mismatches.Count -eq 0 -and $verifiedCount -eq $PinnedBendManifest.Count)
    $proofBendPath = Join-Path $RepoRoot "bend\PROOF.bend"

    if ($bendExe) {
        $sha = Get-LowerSha256 -FilePath $bendExe
        $res = Invoke-BoundedProcess -FilePath $bendExe -Arguments @("--version") -TimeoutSeconds $ProbeTimeoutSeconds
        $ver = Get-FirstNonEmptyLine $res.Stdout
        if (-not $ver) { $ver = "bend CLI" }
        $cliOk = ($res.ExitCode -eq 0 -and -not $res.TimedOut)
        $detail = "bend CLI probed ($cliOk); $verifiedCount/$($PinnedBendManifest.Count) bend/ manifest files verified"
        if ($mismatches.Count -gt 0) {
            $detail += "; mismatches: " + ($mismatches -join ", ")
        }
        return New-ProverRecord -TierName "native" -Provisioned $manifestOk -Path $bendExe -Version $ver -Sha256 $sha -ProbeOk ($manifestOk -and $cliOk) -ProbeDetail $detail -DockerImage $null
    }

    if ($manifestOk) {
        $sha = Get-LowerSha256 -FilePath $proofBendPath
        return New-ProverRecord -TierName "native" -Provisioned $true -Path $proofBendPath -Version "bend2-manifest (6/6 artifacts verified)" -Sha256 $sha -ProbeOk $true -ProbeDetail "6/6 bend/ manifest files match pinned SHA-256; bend CLI not installed (in-process Rust gate active)" -DockerImage $null
    }

    $shaFail = if (Test-Path -LiteralPath $proofBendPath -PathType Leaf) { Get-LowerSha256 -FilePath $proofBendPath } else { $null }
    return New-ProverRecord -TierName "native" -Provisioned $false -Path $proofBendPath -Version $null -Sha256 $shaFail -ProbeOk $false -ProbeDetail ("bend/ manifest verification failed: " + ($mismatches -join ", ")) -DockerImage $null
}

function Probe-Or-Provision-Dafny {
    param([string]$Z3ExePath)

    $dafnyExe = @(
        (Join-Path $DotnetToolsDir "dafny.exe"),
        (Join-Path $VerifiersRoot "dafny\dafny.exe")
    ) | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1

    if (-not $dafnyExe -and -not $CheckOnly) {
        $dotnetCmd = Get-Command dotnet -ErrorAction SilentlyContinue
        if ($dotnetCmd) {
            Write-Host "[provision] Installing Dafny $PinnedDafnyVersion via dotnet tool..."
            $instRes = Invoke-BoundedProcess -FilePath $dotnetCmd.Source -Arguments @("tool", "install", "--global", "dafny", "--version", $PinnedDafnyVersion) -TimeoutSeconds 180
            if ($instRes.ExitCode -ne 0) {
                $updRes = Invoke-BoundedProcess -FilePath $dotnetCmd.Source -Arguments @("tool", "update", "--global", "dafny", "--version", $PinnedDafnyVersion) -TimeoutSeconds 180
            }
            $candidate = Join-Path $DotnetToolsDir "dafny.exe"
            if (Test-Path -LiteralPath $candidate -PathType Leaf) {
                $dafnyExe = $candidate
            }
        }
    }

    if (-not $dafnyExe) {
        return New-ProverRecord -TierName "native" -Provisioned $false -Path $null -Version $null -Sha256 $null -ProbeOk $false -ProbeDetail "dafny.exe not found at $DotnetToolsDir\dafny.exe" -DockerImage $null
    }

    $envOverrides = @{}
    if ($Z3ExePath) {
        $z3Dir = Split-Path -Parent $Z3ExePath
        $envOverrides["PATH"] = "$z3Dir;$env:PATH"
    }

    $sha = Get-LowerSha256 -FilePath $dafnyExe
    $res = Invoke-BoundedProcess -FilePath $dafnyExe -Arguments @("--version") -EnvOverrides $envOverrides -TimeoutSeconds $ProbeTimeoutSeconds
    $ver = Get-FirstNonEmptyLine $res.Stdout
    if ($res.ExitCode -eq 0 -and -not $res.TimedOut -and $ver) {
        return New-ProverRecord -TierName "native" -Provisioned $true -Path $dafnyExe -Version $ver -Sha256 $sha -ProbeOk $true -ProbeDetail "dafny --version succeeded" -DockerImage $null
    }

    $errDetail = if ($res.TimedOut) { $res.Stderr } else { "dafny --version exited $($res.ExitCode): $($res.Stderr)" }
    return New-ProverRecord -TierName "native" -Provisioned $true -Path $dafnyExe -Version $ver -Sha256 $sha -ProbeOk $false -ProbeDetail $errDetail -DockerImage $null
}

function Probe-Or-Provision-Verus {
    param([string]$Z3ExePath)

    $verusRoot = Join-Path $VerifiersRoot "verus"
    $verusExe = Find-BinaryUnderDir -RootDir $verusRoot -PreferredRelativePaths @(
        "verus-x86-win\verus.exe"
    ) -BinaryName "verus.exe"

    if (-not $verusExe -and -not $CheckOnly) {
        try {
            Install-ZipArchiveFromUrl -Url $PinnedVerusUrl -DestinationDir $verusRoot
            $verusExe = Find-BinaryUnderDir -RootDir $verusRoot -PreferredRelativePaths @(
                "verus-x86-win\verus.exe"
            ) -BinaryName "verus.exe"
        } catch {
            return New-ProverRecord -TierName "native" -Provisioned $false -Path $null -Version $null -Sha256 $null -ProbeOk $false -ProbeDetail ("Verus download/install failed: " + $_.Exception.Message) -DockerImage $null
        }
    }

    if (-not $verusExe) {
        return New-ProverRecord -TierName "native" -Provisioned $false -Path $null -Version $null -Sha256 $null -ProbeOk $false -ProbeDetail "verus.exe not found under $verusRoot" -DockerImage $null
    }

    # Verus 0.2026.12.13 requires its bundled Z3 4.16.0 in $verusDir\z3.exe and rejects z3-5.5.0.
    # Always prefer the bundled sibling z3.exe over standalone Z3 when present.
    $verusDir = Split-Path -Parent $verusExe
    $siblingZ3 = Join-Path $verusDir "z3.exe"
    $hasBundledZ3 = Test-Path -LiteralPath $siblingZ3 -PathType Leaf
    $effectiveZ3 = if ($hasBundledZ3) { $siblingZ3 } elseif ($Z3ExePath) { $Z3ExePath } else { $null }
    $envOverrides = @{}
    if ($effectiveZ3) {
        $envOverrides["VERUS_Z3_PATH"] = $effectiveZ3
    }

    $sha = Get-LowerSha256 -FilePath $verusExe
    $res = Invoke-BoundedProcess -FilePath $verusExe -Arguments @("--version") -EnvOverrides $envOverrides -TimeoutSeconds $ProbeTimeoutSeconds
    $ver = $null
    foreach ($line in ($res.Stdout -split "`r?`n")) {
        $t = $line.Trim()
        if ($t -match '^Version:\s*(.+)$') {
            $ver = "Verus " + $Matches[1].Trim()
            break
        }
    }
    if (-not $ver) { $ver = Get-FirstNonEmptyLine $res.Stdout }

    if ($res.ExitCode -eq 0 -and -not $res.TimedOut -and $ver) {
        $detail = if ($effectiveZ3) { "verus --version succeeded (process-local VERUS_Z3_PATH=$effectiveZ3)" } else { "verus --version succeeded" }
        return New-ProverRecord -TierName "native" -Provisioned $true -Path $verusExe -Version $ver -Sha256 $sha -ProbeOk $true -ProbeDetail $detail -DockerImage $null
    }

    $errDetail = if ($res.TimedOut) { $res.Stderr } else { "verus --version exited $($res.ExitCode): $($res.Stderr)" }
    return New-ProverRecord -TierName "native" -Provisioned $true -Path $verusExe -Version $ver -Sha256 $sha -ProbeOk $false -ProbeDetail $errDetail -DockerImage $null
}

function Probe-Or-Provision-FStar {
    param([string]$Z3ExePath)

    $fstarRoot = Join-Path $VerifiersRoot "fstar"
    $fstarExe = Find-BinaryUnderDir -RootDir $fstarRoot -PreferredRelativePaths @(
        "fstar\bin\fstar.exe",
        "bin\fstar.exe"
    ) -BinaryName "fstar.exe"

    if (-not $fstarExe -and -not $CheckOnly) {
        try {
            Install-ZipArchiveFromUrl -Url $PinnedFStarUrl -DestinationDir $fstarRoot
            $fstarExe = Find-BinaryUnderDir -RootDir $fstarRoot -PreferredRelativePaths @(
                "fstar\bin\fstar.exe",
                "bin\fstar.exe"
            ) -BinaryName "fstar.exe"
        } catch {
            return New-ProverRecord -TierName "native" -Provisioned $false -Path $null -Version $null -Sha256 $null -ProbeOk $false -ProbeDetail ("F* download/install failed: " + $_.Exception.Message) -DockerImage $null
        }
    }

    if (-not $fstarExe) {
        return New-ProverRecord -TierName "native" -Provisioned $false -Path $null -Version $null -Sha256 $null -ProbeOk $false -ProbeDetail "fstar.exe not found under $fstarRoot" -DockerImage $null
    }

    $envOverrides = @{}
    if ($Z3ExePath) {
        $z3Dir = Split-Path -Parent $Z3ExePath
        $envOverrides["PATH"] = "$z3Dir;$env:PATH"
    }

    $sha = Get-LowerSha256 -FilePath $fstarExe
    $res = Invoke-BoundedProcess -FilePath $fstarExe -Arguments @("--version") -EnvOverrides $envOverrides -TimeoutSeconds $ProbeTimeoutSeconds
    $ver = Get-FirstNonEmptyLine $res.Stdout
    if ($res.ExitCode -eq 0 -and -not $res.TimedOut -and $ver) {
        $detail = if ($Z3ExePath) { "fstar.exe --version succeeded (process-local Z3 on PATH)" } else { "fstar.exe --version succeeded" }
        return New-ProverRecord -TierName "native" -Provisioned $true -Path $fstarExe -Version $ver -Sha256 $sha -ProbeOk $true -ProbeDetail $detail -DockerImage $null
    }

    $errDetail = if ($res.TimedOut) { $res.Stderr } else { "fstar.exe --version exited $($res.ExitCode): $($res.Stderr)" }
    return New-ProverRecord -TierName "native" -Provisioned $true -Path $fstarExe -Version $ver -Sha256 $sha -ProbeOk $false -ProbeDetail $errDetail -DockerImage $null
}

function Probe-Or-Provision-DockerProver {
    param(
        [string]$ProverId,
        [string]$TargetStage,
        [string]$ImageName,
        [string[]]$FallbackImages = @(),
        [string[]]$ProbeArgs,
        [bool]$DockerReady,
        [string]$DockerExe,
        [string]$DockerUnavailableReason = "Docker daemon unavailable"
    )

    if (-not $DockerReady) {
        return New-ProverRecord -TierName "docker" -Provisioned $false -Path $null -Version $null -Sha256 $null -ProbeOk $false -ProbeDetail $DockerUnavailableReason -DockerImage $ImageName
    }

    $activeImage = $ImageName
    $inspectRes = Invoke-BoundedProcess -FilePath $DockerExe -Arguments @("image", "inspect", $ImageName, "--format", "{{.Id}}") -TimeoutSeconds ([Math]::Max($ProbeTimeoutSeconds, 30))
    $imageExists = ($inspectRes.ExitCode -eq 0 -and -not $inspectRes.TimedOut -and -not [string]::IsNullOrWhiteSpace($inspectRes.Stdout))

    if (-not $imageExists -and -not $RebuildDocker) {
        foreach ($fb in $FallbackImages) {
            $fbRes = Invoke-BoundedProcess -FilePath $DockerExe -Arguments @("image", "inspect", $fb, "--format", "{{.Id}}") -TimeoutSeconds ([Math]::Max($ProbeTimeoutSeconds, 30))
            if ($fbRes.ExitCode -eq 0 -and -not $fbRes.TimedOut -and -not [string]::IsNullOrWhiteSpace($fbRes.Stdout)) {
                if (-not $CheckOnly) {
                    Write-Host "[provision] Tagging cached local image '$fb' -> '$ImageName'..."
                    $tagRes = Invoke-BoundedProcess -FilePath $DockerExe -Arguments @("tag", $fb, $ImageName) -TimeoutSeconds 15
                    if ($tagRes.ExitCode -eq 0) {
                        $inspectRes = Invoke-BoundedProcess -FilePath $DockerExe -Arguments @("image", "inspect", $ImageName, "--format", "{{.Id}}") -TimeoutSeconds ([Math]::Max($ProbeTimeoutSeconds, 30))
                        $imageExists = ($inspectRes.ExitCode -eq 0 -and -not $inspectRes.TimedOut -and -not [string]::IsNullOrWhiteSpace($inspectRes.Stdout))
                        $activeImage = $ImageName
                        break
                    }
                }
                $inspectRes = $fbRes
                $imageExists = $true
                $activeImage = $fb
                break
            }
        }
    }

    if ((-not $imageExists -or $RebuildDocker) -and -not $CheckOnly) {
        if ($PullDocker -and -not $RebuildDocker) {
            Write-Host "[provision] Pulling $ImageName ..."
            $pullRes = Invoke-BoundedProcess -FilePath $DockerExe -Arguments @("pull", $ImageName) -TimeoutSeconds 600
            if ($pullRes.ExitCode -eq 0) {
                $inspectRes = Invoke-BoundedProcess -FilePath $DockerExe -Arguments @("image", "inspect", $ImageName, "--format", "{{.Id}}") -TimeoutSeconds ([Math]::Max($ProbeTimeoutSeconds, 30))
                $imageExists = ($inspectRes.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($inspectRes.Stdout))
                $activeImage = $ImageName
            }
        }

        $shouldBuild = ($IncludeDockerBuild -or $RebuildDocker -or ($Tier -eq "docker" -and -not $PullDocker))
        if ((-not $imageExists -or $RebuildDocker) -and $shouldBuild) {
            $dockerfile = Join-Path $RepoRoot "docker\Dockerfile.formal-verifiers"
            if (Test-Path -LiteralPath $dockerfile -PathType Leaf) {
                $buildContext = Split-Path -Parent $dockerfile
                Write-Host "[provision] Building Docker target '$TargetStage' -> $ImageName ..."
                $buildRes = Invoke-BoundedProcess -FilePath $DockerExe -Arguments @("build", "--target", $TargetStage, "-f", $dockerfile, "-t", $ImageName, $buildContext) -TimeoutSeconds 1800
                if ($buildRes.ExitCode -eq 0) {
                    $inspectRes = Invoke-BoundedProcess -FilePath $DockerExe -Arguments @("image", "inspect", $ImageName, "--format", "{{.Id}}") -TimeoutSeconds ([Math]::Max($ProbeTimeoutSeconds, 30))
                    $imageExists = ($inspectRes.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($inspectRes.Stdout))
                    $activeImage = $ImageName
                } else {
                    return New-ProverRecord -TierName "docker" -Provisioned $false -Path $null -Version $null -Sha256 $null -ProbeOk $false -ProbeDetail ("Docker build failed for target ${TargetStage}: " + (Get-FirstNonEmptyLine $buildRes.Stderr)) -DockerImage $ImageName
                }
            }
        }
    }

    if (-not $imageExists) {
        $modeNote = if ($CheckOnly) { " (-CheckOnly)" } else { "" }
        return New-ProverRecord -TierName "docker" -Provisioned $false -Path $null -Version $null -Sha256 $null -ProbeOk $false -ProbeDetail "Docker image $ImageName not present locally$modeNote" -DockerImage $ImageName
    }

    $rawId = (Get-FirstNonEmptyLine $inspectRes.Stdout)
    $sha = if ($rawId -match '^sha256:([0-9a-fA-F]{64})$') { $Matches[1].ToLowerInvariant() } else { $null }

    $runArgs = @("run", "--rm", "--network=none", "--cap-drop=ALL", "--security-opt=no-new-privileges", $activeImage) + $ProbeArgs
    $probeRes = Invoke-BoundedProcess -FilePath $DockerExe -Arguments $runArgs -TimeoutSeconds ([Math]::Max($ProbeTimeoutSeconds, 45))
    $verLines = @()
    foreach ($line in ($probeRes.Stdout -split "`r?`n")) {
        $t = $line.Trim()
        if ($t.Length -gt 0 -and $t -notmatch '^compiled with') {
            $verLines += $t
        }
    }
    $ver = if ($verLines.Count -gt 0) { ($verLines | Select-Object -First 2) -join "; " } else { $null }

    if ($probeRes.ExitCode -eq 0 -and -not $probeRes.TimedOut -and $ver) {
        return New-ProverRecord -TierName "docker" -Provisioned $true -Path "docker://$activeImage" -Version $ver -Sha256 $sha -ProbeOk $true -ProbeDetail "Hardened docker run probe (--network=none --cap-drop=ALL --security-opt=no-new-privileges) succeeded" -DockerImage $activeImage
    }

    $errDetail = if ($probeRes.TimedOut) { $probeRes.Stderr } else { "Hardened docker run probe exited $($probeRes.ExitCode): $($probeRes.Stderr)" }
    return New-ProverRecord -TierName "docker" -Provisioned $true -Path "docker://$activeImage" -Version $ver -Sha256 $sha -ProbeOk $false -ProbeDetail $errDetail -DockerImage $activeImage
}

$provers = [ordered]@{}
$discoveredPathsForOptionalUserPath = @()

if ($Tier -eq "native" -or $Tier -eq "all") {
    $z3Result = Resolve-Or-Provision-Z3
    $z3Path = $z3Result.Path

    $provers["lean4"] = Probe-Or-Provision-Lean4
    $provers["bend2"] = Probe-Bend2
    $provers["dafny"] = Probe-Or-Provision-Dafny -Z3ExePath $z3Path
    $provers["z3"]    = $z3Result.Record
    $provers["verus"] = Probe-Or-Provision-Verus -Z3ExePath $z3Path
    $provers["fstar"] = Probe-Or-Provision-FStar -Z3ExePath $z3Path

    if ($AddToUserPath -and -not $CheckOnly) {
        foreach ($key in @("lean4", "dafny", "z3", "verus", "fstar")) {
            $p = $provers[$key].path
            if ($p -and (Test-Path -LiteralPath $p -PathType Leaf)) {
                $discoveredPathsForOptionalUserPath += (Split-Path -Parent $p)
            }
        }
        $currentUserPath = [Environment]::GetEnvironmentVariable("Path", "User")
        $parts = @()
        if ($currentUserPath) {
            $parts = $currentUserPath -split ";" | Where-Object { $_ -ne "" }
        }
        $added = $false
        foreach ($dir in ($discoveredPathsForOptionalUserPath | Select-Object -Unique)) {
            if ($parts -notcontains $dir) {
                $parts += $dir
                $added = $true
            }
        }
        if ($added) {
            [Environment]::SetEnvironmentVariable("Path", ($parts -join ";"), "User")
            Write-Host "[provision] Updated User PATH per explicit -AddToUserPath."
        }
    }
}

if ($Tier -eq "docker" -or $Tier -eq "all") {
    $dockerCmd = Get-Command docker -ErrorAction SilentlyContinue
    $dockerExe = if ($dockerCmd) { $dockerCmd.Source } else { $null }
    $dockerReady = $false
    $dockerReason = "docker CLI not found on PATH"
    if ($dockerExe) {
        $infoRes = Invoke-BoundedProcess -FilePath $dockerExe -Arguments @("info", "--format", "{{.ServerVersion}}") -TimeoutSeconds ([Math]::Max($ProbeTimeoutSeconds, 45))
        $dockerReady = ($infoRes.ExitCode -eq 0 -and -not $infoRes.TimedOut -and -not [string]::IsNullOrWhiteSpace($infoRes.Stdout))
        if (-not $dockerReady) {
            $dockerReason = if ($infoRes.TimedOut) { $infoRes.Stderr } else { "docker info failed ($($infoRes.ExitCode)): $(Get-FirstNonEmptyLine $infoRes.Stderr)" }
        }
    }

    $provers["kani"] = Probe-Or-Provision-DockerProver `
        -ProverId "kani" -TargetStage "kani" -ImageName "agentoctopus/verifier-kani:latest" `
        -FallbackImages @("rfchunt-kani:latest", "arxiv-to-code-verifiers:rust-lean") `
        -ProbeArgs @("bash", "-c", "kani --version && cargo kani --version") `
        -DockerReady $dockerReady -DockerExe $dockerExe -DockerUnavailableReason $dockerReason

    $provers["aeneas"] = Probe-Or-Provision-DockerProver `
        -ProverId "aeneas" -TargetStage "aeneas" -ImageName "agentoctopus/verifier-aeneas:latest" `
        -FallbackImages @("arxiv-to-code-verifiers:rust-lean") `
        -ProbeArgs @("bash", "-c", "(charon --version 2>/dev/null || charon version) && (aeneas -version 2>/dev/null || aeneas --version)") `
        -DockerReady $dockerReady -DockerExe $dockerExe -DockerUnavailableReason $dockerReason

    $provers["rocq"] = Probe-Or-Provision-DockerProver `
        -ProverId "rocq" -TargetStage "rocq" -ImageName "agentoctopus/verifier-rocq:latest" `
        -FallbackImages @("arxiv-to-code-verifiers:rocq") `
        -ProbeArgs @("sh", "-lc", "(rocq -v 2>/dev/null || coqc --version) && dune --version") `
        -DockerReady $dockerReady -DockerExe $dockerExe -DockerUnavailableReason $dockerReason

    $provers["isabelle"] = Probe-Or-Provision-DockerProver `
        -ProverId "isabelle" -TargetStage "isabelle" -ImageName "agentoctopus/verifier-isabelle:latest" `
        -FallbackImages @("arxiv-to-code-verifiers:isabelle") `
        -ProbeArgs @("isabelle", "version") `
        -DockerReady $dockerReady -DockerExe $dockerExe -DockerUnavailableReason $dockerReason
}

$manifest = [ordered]@{
    schema_version   = "1.0"
    generated_at_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    host_os          = "windows"
    tier_requested   = $Tier
    provers          = $provers
}

$resolvedOutPath = if ([System.IO.Path]::IsPathRooted($StatusOut)) {
    $StatusOut
} else {
    Join-Path $RepoRoot $StatusOut
}
$outDir = Split-Path -Parent $resolvedOutPath
if ($outDir) {
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
}

$json = $manifest | ConvertTo-Json -Depth 10
[System.IO.File]::WriteAllText($resolvedOutPath, $json + "`n", (New-Object System.Text.UTF8Encoding($false)))

Write-Host "[provision] Wrote toolchain status manifest: $resolvedOutPath"
foreach ($name in $provers.Keys) {
    $r = $provers[$name]
    $statusText = if ($r.probe_ok) { "OK" } elseif ($r.provisioned) { "PROVISIONED_PROBE_FAILED" } else { "NOT_PROVISIONED" }
    Write-Host ("  - {0,-10} [{1,-6}] {2,-24} {3}" -f $name, $r.tier, $statusText, $r.version)
}
