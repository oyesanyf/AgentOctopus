param(
    [string]$Version = "0.2.0",
    [string]$BinDir = "",
    [string]$OutDir = "deploy\windows",
    [switch]$SkipBuild = $false,
    [switch]$SkipSign = $false,
    [switch]$IncludeVerifiers = $false,
    [switch]$SkipVerifiers = $false
)

$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

# Fail-Closed Repository Boundary Check
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

$MsiVersion = $Version -replace '^v', ''
$verParts = $MsiVersion.Split('.')
while ($verParts.Count -lt 4) { $verParts += "0" }
$MsiVersion4 = ($verParts[0..3] -join '.')

# WiX CAB 2 GiB hard ceiling -> enforce conservative 1.5 GiB guard
$WixCabGuardBytes = [int64](1.5 * 1024 * 1024 * 1024)

$RequiredBinNames = @(
    "start.exe",
    "agent_octopus.exe",
    "octopus.exe",
    "octopus-sentinel.exe",
    "octopus-supervisor.exe",
    "octopus-worker.exe"
)
$OptionalBinNames = @(
    "octopus-r8-calibrate.exe",
    "octopus-formal-verifier.exe",
    "octopus-guard-svc.exe"
)

if (-not $BinDir) {
    $BinDir = Join-Path $RepoRoot "target\release"
}

$signtool = "C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe"
if (-not (Test-Path $signtool)) {
    $signtool = "C:\Program Files (x86)\Windows Kits\10\bin\10.0.22621.0\x64\signtool.exe"
}
if (-not (Test-Path $signtool)) {
    $stCmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($stCmd) { $signtool = $stCmd.Source }
}

$CertThumbprint = if ($env:AGENT_OCTOPUS_CERT_THUMBPRINT) {
    $env:AGENT_OCTOPUS_CERT_THUMBPRINT
} else {
    "9A6D3B509500813058EC63183476464FAC8F015B"
}

$localCert = $null
if (-not $SkipSign -and (Test-Path $signtool)) {
    $localCert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
        Where-Object { $_.Thumbprint -eq $CertThumbprint } |
        Select-Object -First 1
}

$tempPfxPath = $null
if (-not $SkipSign -and -not $localCert -and $env:WINDOWS_CODESIGN_PFX_BASE64) {
    $tempPfxPath = Join-Path ([System.IO.Path]::GetTempPath()) ("agentoctopus-sign-" + [Guid]::NewGuid().ToString("N") + ".pfx")
    [System.IO.File]::WriteAllBytes($tempPfxPath, [Convert]::FromBase64String($env:WINDOWS_CODESIGN_PFX_BASE64))
}

function Invoke-CodeSign {
    param([Parameter(Mandatory = $true)][string]$FilePath)
    if ($SkipSign -or -not (Test-Path $signtool)) { return }
    if ($tempPfxPath -and (Test-Path $tempPfxPath)) {
        $pwd = if ($env:WINDOWS_CODESIGN_PFX_PASSWORD) { $env:WINDOWS_CODESIGN_PFX_PASSWORD } else { "" }
        & $signtool sign /f $tempPfxPath /p $pwd /fd SHA256 /tr "http://timestamp.digicert.com" /td SHA256 $FilePath
        if ($LASTEXITCODE -ne 0) { throw "signtool PFX signing failed for $FilePath" }
    } elseif ($null -ne $localCert) {
        & $signtool sign /sha1 $CertThumbprint /fd SHA256 /tr "http://timestamp.digicert.com" /td SHA256 $FilePath
        if ($LASTEXITCODE -ne 0) {
            # Fallback without timestamp server when offline
            & $signtool sign /sha1 $CertThumbprint /fd SHA256 $FilePath
            if ($LASTEXITCODE -ne 0) { throw "signtool local cert signing failed for $FilePath" }
        }
    }
}

function Get-DeterministicGuid {
    param([Parameter(Mandatory = $true)][string]$Seed)
    $md5 = [System.Security.Cryptography.MD5]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Seed)
        $hash = $md5.ComputeHash($bytes)
        return ([Guid]::new($hash)).ToString("D")
    } finally {
        $md5.Dispose()
    }
}

function Copy-FilteredTree {
    param(
        [Parameter(Mandatory = $true)][string]$SourceDir,
        [Parameter(Mandatory = $true)][string]$DestDir,
        [string[]]$ExcludeDirNames = @(),
        [string[]]$ExcludeRelDirPrefixes = @(),
        [string[]]$ExcludeFilePatterns = @()
    )
    if (-not (Test-Path -LiteralPath $SourceDir -PathType Container)) {
        throw "Required source directory missing: $SourceDir"
    }
    $srcResolved = (Resolve-Path -LiteralPath $SourceDir).Path.TrimEnd('\', '/')
    New-Item -ItemType Directory -Path $DestDir -Force | Out-Null

    $stack = New-Object System.Collections.Generic.Stack[string]
    $stack.Push($srcResolved)
    while ($stack.Count -gt 0) {
        $curr = $stack.Pop()
        $relDir = if ($curr.Length -gt $srcResolved.Length) {
            $curr.Substring($srcResolved.Length + 1).Replace('\', '/')
        } else {
            ""
        }

        $targetDir = if ($relDir) { Join-Path $DestDir $relDir.Replace('/', '\') } else { $DestDir }
        New-Item -ItemType Directory -Path $targetDir -Force | Out-Null

        foreach ($sub in Get-ChildItem -LiteralPath $curr -Directory -Force) {
            if ($ExcludeDirNames -contains $sub.Name) { continue }
            $subRel = if ($relDir) { "$relDir/$($sub.Name)" } else { $sub.Name }
            $skipRel = $false
            foreach ($pref in $ExcludeRelDirPrefixes) {
                if ($subRel -eq $pref -or $subRel.StartsWith("$pref/")) {
                    $skipRel = $true
                    break
                }
            }
            if (-not $skipRel) {
                $stack.Push($sub.FullName)
            }
        }

        foreach ($f in Get-ChildItem -LiteralPath $curr -File -Force) {
            $skipFile = $false
            foreach ($pat in $ExcludeFilePatterns) {
                if ($f.Name -like $pat) {
                    $skipFile = $true
                    break
                }
            }
            if (-not $skipFile) {
                Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $targetDir $f.Name) -Force
            }
        }
    }
}

function Get-DirectoryTotalBytes {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return [int64]0 }
    $sum = [int64]0
    foreach ($f in Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue) {
        $sum += [int64]$f.Length
    }
    return $sum
}

function New-WixDirectoryFragment {
    param(
        [Parameter(Mandatory = $true)][string]$SourceRoot,
        [Parameter(Mandatory = $true)][string]$OutWxsPath,
        [Parameter(Mandatory = $true)][string]$ComponentGroupId,
        [Parameter(Mandatory = $true)][string]$IdPrefix,
        [Parameter(Mandatory = $true)][string]$RegistrySubKey,
        [string[]]$SubDirNames = @()
    )

    $rootResolved = (Resolve-Path -LiteralPath $SourceRoot).Path.TrimEnd('\', '/')
    $script:dirCounter = 0
    $script:fileCounter = 0
    $dirXmlLines = New-Object System.Collections.Generic.List[string]
    $compXmlLines = New-Object System.Collections.Generic.List[string]

    function Visit-WixDir {
        param(
            [string]$PhysicalDir,
            [string]$LogicalRelPath,
            [string]$Indent
        )
        $script:dirCounter++
        $dirId = "${IdPrefix}Dir_$($script:dirCounter)"
        $compId = "${IdPrefix}Comp_$($script:dirCounter)"
        $rmId = "${IdPrefix}Rm_$($script:dirCounter)"
        $dirName = [System.Security.SecurityElement]::Escape((Split-Path -Leaf $PhysicalDir))
        $guid = Get-DeterministicGuid -Seed "AgentOctopus:${IdPrefix}:${LogicalRelPath}"

        $dirXmlLines.Add("${Indent}<Directory Id=`"$dirId`" Name=`"$dirName`">")

        $compXmlLines.Add("            <Component Id=`"$compId`" Directory=`"$dirId`" Guid=`"$guid`" Bitness=`"always64`">")
        $compXmlLines.Add("                <RemoveFolder Id=`"$rmId`" Directory=`"$dirId`" On=`"uninstall`" />")
        $compXmlLines.Add("                <RegistryValue Root=`"HKCU`" Key=`"$RegistrySubKey`" Name=`"$dirId`" Type=`"integer`" Value=`"1`" KeyPath=`"yes`" />")

        foreach ($file in (Get-ChildItem -LiteralPath $PhysicalDir -File -Force | Sort-Object Name)) {
            $script:fileCounter++
            $fileId = "${IdPrefix}File_$($script:fileCounter)"
            $escapedSrc = [System.Security.SecurityElement]::Escape($file.FullName)
            $compXmlLines.Add("                <File Id=`"$fileId`" Source=`"$escapedSrc`" />")
        }
        $compXmlLines.Add("            </Component>")

        foreach ($sub in (Get-ChildItem -LiteralPath $PhysicalDir -Directory -Force | Sort-Object Name)) {
            $nextRel = if ($LogicalRelPath) { "$LogicalRelPath/$($sub.Name)" } else { $sub.Name }
            Visit-WixDir -PhysicalDir $sub.FullName -LogicalRelPath $nextRel -Indent ("$Indent    ")
        }

        $dirXmlLines.Add("${Indent}</Directory>")
    }

    if ($SubDirNames.Count -gt 0) {
        foreach ($subName in $SubDirNames) {
            $subPath = Join-Path $rootResolved $subName
            if (Test-Path -LiteralPath $subPath -PathType Container) {
                Visit-WixDir -PhysicalDir $subPath -LogicalRelPath $subName -Indent "                "
            }
        }
    } else {
        foreach ($sub in (Get-ChildItem -LiteralPath $rootResolved -Directory -Force | Sort-Object Name)) {
            Visit-WixDir -PhysicalDir $sub.FullName -LogicalRelPath $sub.Name -Indent "                "
        }
    }

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('<?xml version="1.0" encoding="UTF-8"?>')
    [void]$sb.AppendLine('<Wix xmlns="http://wixtoolset.org/schemas/v4/wxs">')
    [void]$sb.AppendLine('    <Fragment>')
    [void]$sb.AppendLine('        <DirectoryRef Id="INSTALLFOLDER">')
    foreach ($line in $dirXmlLines) { [void]$sb.AppendLine($line) }
    [void]$sb.AppendLine('        </DirectoryRef>')
    [void]$sb.AppendLine("        <ComponentGroup Id=`"$ComponentGroupId`">")
    foreach ($line in $compXmlLines) { [void]$sb.AppendLine($line) }
    [void]$sb.AppendLine('        </ComponentGroup>')
    [void]$sb.AppendLine('    </Fragment>')
    [void]$sb.AppendLine('</Wix>')

    [System.IO.File]::WriteAllText($OutWxsPath, $sb.ToString(), (New-Object System.Text.UTF8Encoding($false)))
    return [PSCustomObject]@{
        Directories = $script:dirCounter
        Files       = $script:fileCounter
    }
}

function Stage-HostTier1Verifiers {
    param(
        [Parameter(Mandatory = $true)][string]$VerifiersDestDir,
        [switch]$ExcludeFstar = $false
    )
    $staged = New-Object System.Collections.Generic.List[object]
    $hostVerifiersRoot = Join-Path $env:LOCALAPPDATA "AgentOctopus\verifiers"
    $dotnetToolsDir = Join-Path $env:USERPROFILE ".dotnet\tools"
    $elanBinDir = Join-Path $env:USERPROFILE ".elan\bin"

    New-Item -ItemType Directory -Path $VerifiersDestDir -Force | Out-Null

    # 1. Z3
    $z3Src = Join-Path $hostVerifiersRoot "z3"
    $z3Exe = Join-Path $z3Src "z3-5.5.0-x64-win\bin\z3.exe"
    if (Test-Path -LiteralPath $z3Exe -PathType Leaf) {
        $z3Dst = Join-Path $VerifiersDestDir "z3"
        Copy-FilteredTree -SourceDir $z3Src -DestDir $z3Dst
        $staged.Add([ordered]@{
            prover         = "z3"
            bundle_kind    = "full_standalone_binary"
            staged_rel_dir = "verifiers/z3"
            exe_rel_path   = "verifiers/z3/z3-5.5.0-x64-win/bin/z3.exe"
            file_count     = (Get-ChildItem -LiteralPath $z3Dst -Recurse -File).Count
            total_bytes    = (Get-DirectoryTotalBytes -Path $z3Dst)
            exe_sha256     = (Get-FileHash -LiteralPath (Join-Path $z3Dst "z3-5.5.0-x64-win\bin\z3.exe") -Algorithm SHA256).Hash.ToLowerInvariant()
        })
    }

    # 2. Verus
    $verusSrc = Join-Path $hostVerifiersRoot "verus"
    $verusExe = Join-Path $verusSrc "verus-x86-win\verus.exe"
    if (Test-Path -LiteralPath $verusExe -PathType Leaf) {
        $verusDst = Join-Path $VerifiersDestDir "verus"
        Copy-FilteredTree -SourceDir $verusSrc -DestDir $verusDst
        $staged.Add([ordered]@{
            prover         = "verus"
            bundle_kind    = "full_standalone_binary"
            staged_rel_dir = "verifiers/verus"
            exe_rel_path   = "verifiers/verus/verus-x86-win/verus.exe"
            file_count     = (Get-ChildItem -LiteralPath $verusDst -Recurse -File).Count
            total_bytes    = (Get-DirectoryTotalBytes -Path $verusDst)
            exe_sha256     = (Get-FileHash -LiteralPath (Join-Path $verusDst "verus-x86-win\verus.exe") -Algorithm SHA256).Hash.ToLowerInvariant()
        })
    }

    # 3. F* (optional exclusion if CAB size guard triggers)
    if (-not $ExcludeFstar) {
        $fstarSrc = Join-Path $hostVerifiersRoot "fstar"
        $fstarExe = Join-Path $fstarSrc "fstar\bin\fstar.exe"
        if (Test-Path -LiteralPath $fstarExe -PathType Leaf) {
            $fstarDst = Join-Path $VerifiersDestDir "fstar"
            Copy-FilteredTree -SourceDir $fstarSrc -DestDir $fstarDst
            $staged.Add([ordered]@{
                prover         = "fstar"
                bundle_kind    = "full_standalone_binary"
                staged_rel_dir = "verifiers/fstar"
                exe_rel_path   = "verifiers/fstar/fstar/bin/fstar.exe"
                file_count     = (Get-ChildItem -LiteralPath $fstarDst -Recurse -File).Count
                total_bytes    = (Get-DirectoryTotalBytes -Path $fstarDst)
                exe_sha256     = (Get-FileHash -LiteralPath (Join-Path $fstarDst "fstar\bin\fstar.exe") -Algorithm SHA256).Hash.ToLowerInvariant()
            })
        }
    }

    # 4. Dafny (.dotnet\tools\dafny.exe + .store\dafny)
    $dafnyExe = Join-Path $dotnetToolsDir "dafny.exe"
    if (Test-Path -LiteralPath $dafnyExe -PathType Leaf) {
        $dafnyDst = Join-Path $VerifiersDestDir "dafny"
        New-Item -ItemType Directory -Path $dafnyDst -Force | Out-Null
        Copy-Item -LiteralPath $dafnyExe -Destination (Join-Path $dafnyDst "dafny.exe") -Force
        $dafnyStore = Join-Path $dotnetToolsDir ".store\dafny"
        if (Test-Path -LiteralPath $dafnyStore -PathType Container) {
            Copy-FilteredTree -SourceDir $dafnyStore -DestDir (Join-Path $dafnyDst ".store\dafny")
        }
        $staged.Add([ordered]@{
            prover         = "dafny"
            bundle_kind    = "full_standalone_binary"
            staged_rel_dir = "verifiers/dafny"
            exe_rel_path   = "verifiers/dafny/dafny.exe"
            file_count     = (Get-ChildItem -LiteralPath $dafnyDst -Recurse -File).Count
            total_bytes    = (Get-DirectoryTotalBytes -Path $dafnyDst)
            exe_sha256     = (Get-FileHash -LiteralPath (Join-Path $dafnyDst "dafny.exe") -Algorithm SHA256).Hash.ToLowerInvariant()
        })
    }

    # 5. Lean 4 / Lake elan shims (%USERPROFILE%\.elan\bin + pinned lean-toolchain note)
    $lakeExe = Join-Path $elanBinDir "lake.exe"
    if (Test-Path -LiteralPath $lakeExe -PathType Leaf) {
        $leanBinDst = Join-Path $VerifiersDestDir "lean\bin"
        Copy-FilteredTree -SourceDir $elanBinDir -DestDir $leanBinDst
        $tcFile = Join-Path $RepoRoot "formal\lean-toolchain"
        if (Test-Path -LiteralPath $tcFile -PathType Leaf) {
            Copy-Item -LiteralPath $tcFile -Destination (Join-Path $VerifiersDestDir "lean\lean-toolchain") -Force
        }
        $staged.Add([ordered]@{
            prover         = "lean4"
            bundle_kind    = "elan_shims_and_toolchain_spec"
            note           = "Full .olean stdlib toolchain is installed via scripts/provision_formal_verifiers.ps1 to stay within the 2 GiB WiX CAB limit."
            staged_rel_dir = "verifiers/lean/bin"
            exe_rel_path   = "verifiers/lean/bin/lake.exe"
            file_count     = (Get-ChildItem -LiteralPath (Join-Path $VerifiersDestDir "lean") -Recurse -File).Count
            total_bytes    = (Get-DirectoryTotalBytes -Path (Join-Path $VerifiersDestDir "lean"))
            exe_sha256     = (Get-FileHash -LiteralPath (Join-Path $leanBinDst "lake.exe") -Algorithm SHA256).Hash.ToLowerInvariant()
        })
    }

    if ($staged.Count -gt 0) {
        $fstarMatches = @($staged | Where-Object { $_.prover -eq "fstar" })
        $fstarIncluded = (-not $ExcludeFstar.IsPresent) -and ($fstarMatches.Count -gt 0)
        $proverList = @($staged.ToArray())
        $generatedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        $manifestObj = [ordered]@{
            schema_version     = "1.0"
            generated_at_utc   = $generatedUtc
            version            = $MsiVersion
            zero_touch_path    = $true
            fstar_included     = $fstarIncluded
            provers            = $proverList
        }
        $manifestJson = $manifestObj | ConvertTo-Json -Depth 5
        [System.IO.File]::WriteAllText((Join-Path $VerifiersDestDir "VERIFIER_BUNDLE_MANIFEST.json"), $manifestJson, (New-Object System.Text.UTF8Encoding($false)))
    }

    $resultArr = $staged.ToArray()
    return ,$resultArr
}

$StageRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("ao-" + [Guid]::NewGuid().ToString("N").Substring(0, 8))

try {
    if (-not $SkipBuild) {
        Write-Host "[1/5] Building all AgentOctopus Windows x86_64 release binaries (CARGO_BUILD_JOBS=1, CARGO_INCREMENTAL=0)..." -ForegroundColor Cyan
        $env:CARGO_BUILD_JOBS = "1"
        $env:CARGO_INCREMENTAL = "0"
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            for ($attempt = 1; $attempt -le 20; $attempt++) {
                if ($null -ne $localCert -and (Test-Path $signtool)) {
                    $unsigned = @()
                    foreach ($dir in @("$RepoRoot\target\release\build", "$RepoRoot\target\release\deps")) {
                        if (Test-Path $dir) {
                            $unsigned += Get-ChildItem -Path $dir -Recurse -Include "*.exe","*.dll" -File -ErrorAction SilentlyContinue |
                                Where-Object {
                                    $s = Get-AuthenticodeSignature $_.FullName -ErrorAction SilentlyContinue
                                    (-not $s) -or ($null -eq $s.SignerCertificate)
                                } | Select-Object -ExpandProperty FullName
                        }
                    }
                    if ($unsigned.Count -gt 0) {
                        for ($off = 0; $off -lt $unsigned.Count; $off += 40) {
                            $chunk = $unsigned[$off..([Math]::Min($off + 39, $unsigned.Count - 1))]
                            & $signtool sign /sha1 $CertThumbprint /fd SHA256 /q @chunk 2>$null
                        }
                    }
                }
                & cargo build --release --bins -j 1 --manifest-path (Join-Path $RepoRoot "Cargo.toml")
                if ($LASTEXITCODE -eq 0) { break }
                if ($attempt -eq 20) { throw "cargo build --release --bins failed after 20 attempts" }
                Start-Sleep -Milliseconds 400
            }
        } finally {
            $ErrorActionPreference = $prevEap
        }
    }

    Write-Host "[2/5] Verifying release binaries, Bend 2, formal/, stride_pipeline/, scripts/, and docker/ assets..." -ForegroundColor Cyan
    $ActiveBins = New-Object System.Collections.Generic.List[string]
    foreach ($bin in $RequiredBinNames) {
        $p = Join-Path $BinDir $bin
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) {
            throw "Missing required release binary: $p"
        }
        Invoke-CodeSign -FilePath $p
        $ActiveBins.Add($bin)
    }
    $IncludeR8Calibrate = "0"
    $IncludeFormalVerifier = "0"
    $IncludeGuardSvc = "0"
    foreach ($optBin in $OptionalBinNames) {
        $p = Join-Path $BinDir $optBin
        if (Test-Path -LiteralPath $p -PathType Leaf) {
            Invoke-CodeSign -FilePath $p
            $ActiveBins.Add($optBin)
            if ($optBin -eq "octopus-r8-calibrate.exe") { $IncludeR8Calibrate = "1" }
            if ($optBin -eq "octopus-formal-verifier.exe") { $IncludeFormalVerifier = "1" }
            if ($optBin -eq "octopus-guard-svc.exe") { $IncludeGuardSvc = "1" }
        } else {
            Write-Host "[*] Optional binary not present in BinDir (skipping): $p" -ForegroundColor Yellow
        }
    }

    $BendSourceFiles = @(
        "bend\Containment.bend",
        "bend\LAWS.bend",
        "bend\PROOF.bend",
        "bend\dist\containment.c",
        "bend\dist\containment.mjs",
        "bend\dist\PROOF.bendtt"
    )
    foreach ($bf in $BendSourceFiles) {
        $bp = Join-Path $RepoRoot $bf
        if (-not (Test-Path -LiteralPath $bp -PathType Leaf)) {
            throw "Missing required Bend 2 artifact: $bp"
        }
    }

    $RequiredFormalAssets = @(
        "formal\proof_manifest.json",
        "formal\rust_kernel\src\lib.rs",
        "formal\verus\no_breakin_breakout_verus.rs",
        "formal\AgentOctopusFormal\NoBreakInNoBreakOutSignals.lean",
        "formal\AgentOctopusFormal\AeneasContainment.lean",
        "formal\AgentOctopusFormal\AxiomAudit.lean",
        "formal\dafny\NoBreakInNoBreakOut.dfy",
        "formal\fstar\NoBreakInNoBreakOut.fst",
        "formal\rocq\NoBreakInNoBreakOut.v",
        "formal\isabelle\NoBreakInNoBreakOut.thy",
        "formal\isabelle\ROOT",
        "formal\mathlib_ext\AgentOctopusMathlibExt.lean",
        "stride_pipeline\architecture_graph.json",
        "stride_pipeline\stride_threats.json",
        "stride_pipeline\threat_model_status.json",
        "stride_pipeline\pipeline.py",
        "stride_pipeline\schemas.py",
        "stride_pipeline\__init__.py",
        "scripts\provision_formal_verifiers.ps1",
        "scripts\provision_formal_verifiers.sh",
        "scripts\run_aeneas_extract.ps1",
        "scripts\create_desktop_shortcut.ps1",
        "assets\icons\agent_octopus.ico",
        "docker\Dockerfile.formal-verifiers"
    )
    foreach ($ra in $RequiredFormalAssets) {
        $ap = Join-Path $RepoRoot $ra
        if (-not (Test-Path -LiteralPath $ap -PathType Leaf)) {
            throw "Missing required formal/STRIDE/script/docker asset: $ap"
        }
    }

    # Verify WiX manifest enforces Zero-Touch PATH
    $wxsPath = Join-Path $RepoRoot "wix\AgentOctopus.wxs"
    $wxsContent = Get-Content -LiteralPath $wxsPath -Raw -Encoding UTF8
    if ($wxsContent -match '<Environment[^>]*') {
        throw "FATAL: wix/AgentOctopus.wxs violates Zero-Touch PATH invariant!"
    }

    # Stage formal/, stride_pipeline/, scripts/, docker/ into $AssetsStageDir
    $AssetsStageDir = Join-Path $StageRoot "assets"
    New-Item -ItemType Directory -Path $AssetsStageDir -Force | Out-Null

    Copy-FilteredTree `
        -SourceDir (Join-Path $RepoRoot "formal") `
        -DestDir (Join-Path $AssetsStageDir "formal") `
        -ExcludeDirNames @(".lake") `
        -ExcludeRelDirPrefixes @("rust_kernel/target")

    Copy-FilteredTree `
        -SourceDir (Join-Path $RepoRoot "stride_pipeline") `
        -DestDir (Join-Path $AssetsStageDir "stride_pipeline") `
        -ExcludeDirNames @("__pycache__") `
        -ExcludeFilePatterns @("*.pyc", "*.pyo")

    $ScriptsStage = Join-Path $AssetsStageDir "scripts"
    New-Item -ItemType Directory -Path $ScriptsStage -Force | Out-Null
    foreach ($sc in @("provision_formal_verifiers.ps1", "provision_formal_verifiers.sh", "run_aeneas_extract.ps1")) {
        Copy-Item -LiteralPath (Join-Path $RepoRoot "scripts\$sc") -Destination (Join-Path $ScriptsStage $sc) -Force
    }

    $DockerStage = Join-Path $AssetsStageDir "docker"
    New-Item -ItemType Directory -Path $DockerStage -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $RepoRoot "docker\Dockerfile.formal-verifiers") -Destination (Join-Path $DockerStage "Dockerfile.formal-verifiers") -Force

    $StagedAssetsWxs = Join-Path $StageRoot "StagedAssets.wxs"
    $assetStats = New-WixDirectoryFragment `
        -SourceRoot $AssetsStageDir `
        -OutWxsPath $StagedAssetsWxs `
        -ComponentGroupId "StagedFormalAndStrideAssets" `
        -IdPrefix "Asset" `
        -RegistrySubKey "Software\AgentOctopus\Assets" `
        -SubDirNames @("formal", "stride_pipeline", "scripts", "docker")
    Write-Host "[+] Staged formal/STRIDE/scripts/docker assets: $($assetStats.Files) files across $($assetStats.Directories) directories." -ForegroundColor Green

    $FullOutDir = if ([System.IO.Path]::IsPathRooted($OutDir)) { $OutDir } else { Join-Path $RepoRoot $OutDir }
    New-Item -ItemType Directory -Path $FullOutDir -Force | Out-Null

    $MsiOut = Join-Path $FullOutDir "AgentOctopus-$MsiVersion-x86_64.msi"
    $ZipOut = Join-Path $FullOutDir "AgentOctopus-$MsiVersion-windows-x86_64.zip"
    $VerifiersZipOut = Join-Path $FullOutDir "AgentOctopus-$MsiVersion-verifiers-windows-x86_64.zip"

    # Stage side-by-side Tier 1 Verifiers bundle & evaluate WiX < 1.5 GiB CAB guard
    $CoreBytes = [int64]0
    foreach ($bin in $ActiveBins) {
        $CoreBytes += [int64](Get-Item -LiteralPath (Join-Path $BinDir $bin)).Length
    }
    $CoreBytes += Get-DirectoryTotalBytes -Path $AssetsStageDir
    $CoreBytes += [int64](Get-Item -LiteralPath (Join-Path $RepoRoot "config\egress_domains.json")).Length
    foreach ($bf in $BendSourceFiles) {
        $CoreBytes += [int64](Get-Item -LiteralPath (Join-Path $RepoRoot $bf)).Length
    }

    $SideVerifiersParent = Join-Path $StageRoot "side_verifiers"
    $SideVerifiersDir = Join-Path $SideVerifiersParent "verifiers"
    $sideStaged = @()
    $VerifiersZipCreated = $false
    if (-not $SkipVerifiers) {
        $sideStaged = Stage-HostTier1Verifiers -VerifiersDestDir $SideVerifiersDir
        if ($sideStaged.Count -gt 0) {
            if (Test-Path -LiteralPath $VerifiersZipOut) { Remove-Item -Force $VerifiersZipOut }
            [System.IO.Compression.ZipFile]::CreateFromDirectory(
                $SideVerifiersParent,
                $VerifiersZipOut,
                [System.IO.Compression.CompressionLevel]::Optimal,
                $false
            )
            $VerifiersZipCreated = $true
            $sideBytes = Get-DirectoryTotalBytes -Path $SideVerifiersDir
            Write-Host ("[+] Created side-by-side Tier 1 verifiers ZIP: {0} ({1} provers, {2:N2} MB uncompressed)" -f $VerifiersZipOut, $sideStaged.Count, ($sideBytes / 1MB)) -ForegroundColor Green
        } else {
            Write-Host "[*] No host Tier 1 verifiers found; skipping side-by-side verifiers ZIP." -ForegroundColor Yellow
        }
    }

    $EmbedVerifiers = $false
    $EmbeddedVerifiersDir = Join-Path $StageRoot "embedded_verifiers\verifiers"
    $EmbeddedVerifiersWxs = Join-Path $StageRoot "StagedVerifiers.wxs"
    $EmbeddedProvers = @()
    if (-not $SkipVerifiers -and $sideStaged.Count -gt 0) {
        $allVerifiersBytes = Get-DirectoryTotalBytes -Path $SideVerifiersDir
        $projectedFull = $CoreBytes + $allVerifiersBytes
        if ($projectedFull -lt $WixCabGuardBytes) {
            Copy-FilteredTree -SourceDir $SideVerifiersDir -DestDir $EmbeddedVerifiersDir
            $EmbeddedProvers = @($sideStaged | ForEach-Object { $_.prover })
            $EmbedVerifiers = $true
            Write-Host ("[+] Embedding all Tier 1 verifiers in MSI/ZIP ({0:N2} MiB < 1536 MiB CAB guard)." -f ($projectedFull / 1MB)) -ForegroundColor Green
        } else {
            # Fallback to lightweight Tier 1 subset (z3 + verus + dafny + lean) without 797 MB fstar
            $lightStaged = Stage-HostTier1Verifiers -VerifiersDestDir $EmbeddedVerifiersDir -ExcludeFstar
            $lightBytes = Get-DirectoryTotalBytes -Path $EmbeddedVerifiersDir
            $projectedLight = $CoreBytes + $lightBytes
            if ($lightStaged.Count -gt 0 -and $projectedLight -lt $WixCabGuardBytes) {
                $EmbeddedProvers = @($lightStaged | ForEach-Object { $_.prover })
                $EmbedVerifiers = $true
                Write-Host ("[+] Embedding lightweight Tier 1 verifiers ({0}) in MSI/ZIP ({1:N2} MiB < 1536 MiB CAB guard; full fstar in side-by-side ZIP)." -f ($EmbeddedProvers -join ", "), ($projectedLight / 1MB)) -ForegroundColor Yellow
            } elseif ($IncludeVerifiers) {
                throw "Projected MSI payload ($projectedLight bytes) exceeds WiX 1.5 GiB CAB guard ($WixCabGuardBytes bytes)."
            } else {
                Write-Host ("[!] Skipping embedded MSI verifiers ({0:N2} MiB >= 1536 MiB CAB guard); use side-by-side verifiers ZIP." -f ($projectedFull / 1MB)) -ForegroundColor Yellow
            }
        }
    }

    if ($EmbedVerifiers) {
        $verifStats = New-WixDirectoryFragment `
            -SourceRoot (Join-Path $StageRoot "embedded_verifiers") `
            -OutWxsPath $EmbeddedVerifiersWxs `
            -ComponentGroupId "StagedVerifierAssets" `
            -IdPrefix "Verif" `
            -RegistrySubKey "Software\AgentOctopus\Verifiers" `
            -SubDirNames @("verifiers")
        Write-Host "[+] Generated WiX verifier fragment: $($verifStats.Files) files across $($verifStats.Directories) directories." -ForegroundColor Cyan
    }

    # Resolve wix.exe (WiX v4/v5 dotnet global tool)
    $wixExe = $null
    $wixCmd = Get-Command wix.exe -ErrorAction SilentlyContinue
    if ($wixCmd) {
        $wixExe = $wixCmd.Source
    } elseif (Test-Path "$env:USERPROFILE\.dotnet\tools\wix.exe") {
        $wixExe = "$env:USERPROFILE\.dotnet\tools\wix.exe"
    } else {
        Write-Host "[*] Installing WiX v5 dotnet global tool (process-scoped PATH only)..." -ForegroundColor Yellow
        & dotnet tool install --global wix --version 5.0.2
        $wixExe = "$env:USERPROFILE\.dotnet\tools\wix.exe"
    }
    if (-not (Test-Path -LiteralPath $wixExe -PathType Leaf)) {
        throw "wix.exe not found after installation attempt"
    }

    Write-Host "[3/5] Building WiX v5 MSI (with built-in MSI ICE validation) -> $MsiOut (Version=$MsiVersion4)..." -ForegroundColor Cyan
    $wixArgs = @(
        "build",
        "-d", "Version=$MsiVersion4",
        "-d", "BinDir=$BinDir",
        "-d", "IncludeR8Calibrate=$IncludeR8Calibrate",
        "-d", "IncludeFormalVerifier=$IncludeFormalVerifier",
        "-d", "IncludeGuardSvc=$IncludeGuardSvc",
        "-d", "IncludeStagedAssets=1",
        "-d", ("IncludeVerifiers=" + $(if ($EmbedVerifiers) { "1" } else { "0" })),
        "-arch", "x64",
        "-o", $MsiOut,
        $wxsPath,
        $StagedAssetsWxs
    )
    if ($EmbedVerifiers) {
        $wixArgs += $EmbeddedVerifiersWxs
    }
    & $wixExe @wixArgs
    if ($LASTEXITCODE -ne 0) {
        throw "wix build (and built-in ICE validation) failed with exit code $LASTEXITCODE"
    }

    Write-Host "[4/5] Verifying MSI Database Tables (Zero-Touch PATH, Binaries, Formal/STRIDE/Scripts, Metadata)..." -ForegroundColor Cyan
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $db = $installer.OpenDatabase($MsiOut, 0)
    try {
        $view = $db.OpenView("SELECT Value FROM Property WHERE Property='ProductName'")
        $view.Execute()
        $rec = $view.Fetch()
        $prodName = $rec.StringData(1)
        $view.Close()
        if ($prodName -ne "Agent Octopus") {
            throw "Unexpected MSI ProductName: $prodName"
        }

        $fileView = $db.OpenView("SELECT FileName FROM File")
        $fileView.Execute()
        $msiFiles = New-Object System.Collections.Generic.List[string]
        while ($null -ne ($frec = $fileView.Fetch())) {
            $msiFiles.Add($frec.StringData(1))
        }
        $fileView.Close()

        # WiX FileName column uses "short|long" format when long name differs from 8.3
        $msiLongNames = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($entry in $msiFiles) {
            if ($entry -match '\|(.+)$') {
                [void]$msiLongNames.Add($Matches[1])
            } else {
                [void]$msiLongNames.Add($entry)
            }
        }

        foreach ($bin in $ActiveBins) {
            if (-not $msiLongNames.Contains($bin)) {
                throw "MSI File table missing expected binary: $bin"
            }
        }
        foreach ($expectedLeaf in @(
            "egress_domains.json",
            "Containment.bend", "LAWS.bend", "PROOF.bend",
            "containment.c", "containment.mjs", "PROOF.bendtt",
            "proof_manifest.json",
            "NoBreakInNoBreakOutSignals.lean", "AeneasContainment.lean", "AxiomAudit.lean",
            "no_breakin_breakout_verus.rs", "NoBreakInNoBreakOut.dfy",
            "NoBreakInNoBreakOut.fst", "NoBreakInNoBreakOut.v",
            "NoBreakInNoBreakOut.thy", "ROOT", "AgentOctopusMathlibExt.lean",
            "architecture_graph.json", "stride_threats.json", "threat_model_status.json",
            "pipeline.py", "schemas.py", "receipt.json",
            "provision_formal_verifiers.ps1", "provision_formal_verifiers.sh", "run_aeneas_extract.ps1",
            "Dockerfile.formal-verifiers"
        )) {
            if (-not $msiLongNames.Contains($expectedLeaf)) {
                throw "MSI File table missing expected artifact: $expectedLeaf"
            }
        }

        if ($EmbedVerifiers) {
            if (-not $msiLongNames.Contains("VERIFIER_BUNDLE_MANIFEST.json")) {
                throw "MSI File table missing VERIFIER_BUNDLE_MANIFEST.json despite embedded verifiers enabled"
            }
            foreach ($pName in $EmbeddedProvers) {
                $exeLeaf = switch ($pName) {
                    "z3"    { "z3.exe" }
                    "verus" { "verus.exe" }
                    "fstar" { "fstar.exe" }
                    "dafny" { "dafny.exe" }
                    "lean4" { "lake.exe" }
                    default { "" }
                }
                if ($exeLeaf -and -not $msiLongNames.Contains($exeLeaf)) {
                    throw "MSI File table missing embedded verifier executable: $exeLeaf"
                }
            }
        }

        # Verify Icon table, ARPPRODUCTICON property, and DesktopFolder shortcut
        $iconView = $db.OpenView("SELECT Name FROM Icon WHERE Name='AgentOctopusIcon.exe'")
        $iconView.Execute()
        $iconRec = $iconView.Fetch()
        $iconView.Close()
        if ($null -eq $iconRec) {
            throw "MSI Icon table missing AgentOctopusIcon.exe"
        }
        $arpView = $db.OpenView("SELECT Value FROM Property WHERE Property='ARPPRODUCTICON'")
        $arpView.Execute()
        $arpRec = $arpView.Fetch()
        $arpView.Close()
        if ($null -eq $arpRec -or $arpRec.StringData(1) -ne "AgentOctopusIcon.exe") {
            throw "MSI missing ARPPRODUCTICON=AgentOctopusIcon.exe property"
        }
        $deskView = $db.OpenView("SELECT Directory_ FROM Shortcut WHERE Shortcut='ApplicationDesktopShortcut'")
        $deskView.Execute()
        $deskRec = $deskView.Fetch()
        $deskView.Close()
        if ($null -eq $deskRec -or $deskRec.StringData(1) -ne "DesktopFolder") {
            throw "MSI Shortcut table missing ApplicationDesktopShortcut in DesktopFolder"
        }

        # Verify Environment table does not exist (Zero-Touch PATH invariant)
        $tblView = $db.OpenView("SELECT Name FROM _Tables WHERE Name='Environment'")
        $tblView.Execute()
        $trec = $tblView.Fetch()
        $tblView.Close()
        if ($null -ne $trec) {
            throw "MSI violates Zero-Touch PATH invariant: Environment table must not exist"
        }

        # Verify post-install LaunchWebUiDashboard CustomAction is wired to load the Web UI
        $caView = $db.OpenView("SELECT Action FROM CustomAction WHERE Action='LaunchWebUiDashboard'")
        $caView.Execute()
        $carec = $caView.Fetch()
        $caView.Close()
        if ($null -eq $carec) {
            throw "MSI missing required post-install LaunchWebUiDashboard CustomAction"
        }
        $seqView = $db.OpenView("SELECT Action FROM InstallExecuteSequence WHERE Action='LaunchWebUiDashboard'")
        $seqView.Execute()
        $seqrec = $seqView.Fetch()
        $seqView.Close()
        if ($null -eq $seqrec) {
            throw "MSI InstallExecuteSequence missing LaunchWebUiDashboard"
        }

        Write-Host "[+] MSI database verified: ProductName='$prodName', $($msiFiles.Count) files, formal/STRIDE/scripts/docker present, LaunchWebUiDashboard active, zero Environment/PATH table." -ForegroundColor Green
    } finally {
        [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($db)
        [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($installer)
    }

    Invoke-CodeSign -FilePath $MsiOut

    Write-Host "[5/5] Creating portable ZIP bundle, verifying ZIP archives, and writing SHA256SUMS..." -ForegroundColor Cyan
    $ZipStageDir = Join-Path $StageRoot "portable_zip"
    New-Item -ItemType Directory -Path (Join-Path $ZipStageDir "config") -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $ZipStageDir "bend\dist") -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $ZipStageDir "assets\icons") -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $ZipStageDir "scripts") -Force | Out-Null

    foreach ($bin in $ActiveBins) {
        Copy-Item -LiteralPath (Join-Path $BinDir $bin) -Destination (Join-Path $ZipStageDir $bin) -Force
    }
    Copy-Item -LiteralPath (Join-Path $RepoRoot "config\egress_domains.json") -Destination (Join-Path $ZipStageDir "config\egress_domains.json") -Force
    Copy-Item -LiteralPath (Join-Path $RepoRoot "assets\icons\agent_octopus.ico") -Destination (Join-Path $ZipStageDir "assets\icons\agent_octopus.ico") -Force
    Copy-Item -LiteralPath (Join-Path $RepoRoot "scripts\create_desktop_shortcut.ps1") -Destination (Join-Path $ZipStageDir "scripts\create_desktop_shortcut.ps1") -Force
    foreach ($bf in @("Containment.bend", "LAWS.bend", "PROOF.bend")) {
        Copy-Item -LiteralPath (Join-Path $RepoRoot "bend\$bf") -Destination (Join-Path $ZipStageDir "bend\$bf") -Force
    }
    foreach ($df in @("containment.c", "containment.mjs", "PROOF.bendtt")) {
        Copy-Item -LiteralPath (Join-Path $RepoRoot "bend\dist\$df") -Destination (Join-Path $ZipStageDir "bend\dist\$df") -Force
    }
    Copy-FilteredTree -SourceDir $AssetsStageDir -DestDir $ZipStageDir
    if ($EmbedVerifiers) {
        Copy-FilteredTree -SourceDir $EmbeddedVerifiersDir -DestDir (Join-Path $ZipStageDir "verifiers")
    }
    Copy-Item -LiteralPath (Join-Path $RepoRoot "LICENSE-MIT") -Destination $ZipStageDir -Force -ErrorAction SilentlyContinue
    Copy-Item -LiteralPath (Join-Path $RepoRoot "LICENSE-APACHE") -Destination $ZipStageDir -Force -ErrorAction SilentlyContinue
    Copy-Item -LiteralPath (Join-Path $RepoRoot "README.md") -Destination $ZipStageDir -Force -ErrorAction SilentlyContinue

    if (Test-Path -LiteralPath $ZipOut) { Remove-Item -Force $ZipOut }
    [System.IO.Compression.ZipFile]::CreateFromDirectory(
        $ZipStageDir,
        $ZipOut,
        [System.IO.Compression.CompressionLevel]::Optimal,
        $false
    )

    # Verify portable ZIP contents
    $zipArchive = [System.IO.Compression.ZipFile]::OpenRead($ZipOut)
    try {
        $zipEntries = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($e in $zipArchive.Entries) {
            [void]$zipEntries.Add($e.FullName.Replace('\', '/'))
        }
        foreach ($bin in $ActiveBins) {
            if (-not $zipEntries.Contains($bin)) {
                throw "Portable ZIP missing expected binary: $bin"
            }
        }
        foreach ($reqZipEntry in @(
            "config/egress_domains.json",
            "bend/LAWS.bend",
            "bend/dist/PROOF.bendtt",
            "formal/proof_manifest.json",
            "formal/rust_kernel/src/lib.rs",
            "stride_pipeline/architecture_graph.json",
            "stride_pipeline/stride_threats.json",
            "stride_pipeline/threat_model_status.json",
            "stride_pipeline/pipeline.py",
            "scripts/provision_formal_verifiers.ps1",
            "scripts/provision_formal_verifiers.sh",
            "scripts/run_aeneas_extract.ps1",
            "scripts/create_desktop_shortcut.ps1",
            "assets/icons/agent_octopus.ico",
            "docker/Dockerfile.formal-verifiers"
        )) {
            if (-not $zipEntries.Contains($reqZipEntry)) {
                throw "Portable ZIP missing required entry: $reqZipEntry"
            }
        }
        if ($EmbedVerifiers -and -not $zipEntries.Contains("verifiers/VERIFIER_BUNDLE_MANIFEST.json")) {
            throw "Portable ZIP missing verifiers/VERIFIER_BUNDLE_MANIFEST.json"
        }
        foreach ($e in $zipEntries) {
            if ($e -like "formal/.lake/*" -or $e -like "formal/mathlib_ext/.lake/*" -or $e -like "formal/rust_kernel/target/*") {
                throw "Portable ZIP leaked build cache artifact: $e"
            }
        }
        Write-Host "[+] Portable ZIP verified ($($zipEntries.Count) entries)." -ForegroundColor Green
    } finally {
        $zipArchive.Dispose()
    }

    if ($VerifiersZipCreated) {
        $vZipArchive = [System.IO.Compression.ZipFile]::OpenRead($VerifiersZipOut)
        try {
            $vEntries = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($e in $vZipArchive.Entries) {
                [void]$vEntries.Add($e.FullName.Replace('\', '/'))
            }
            if (-not $vEntries.Contains("verifiers/VERIFIER_BUNDLE_MANIFEST.json")) {
                throw "Verifiers ZIP missing verifiers/VERIFIER_BUNDLE_MANIFEST.json"
            }
            foreach ($st in $sideStaged) {
                if (-not $vEntries.Contains($st.exe_rel_path)) {
                    throw "Verifiers ZIP missing staged binary: $($st.exe_rel_path)"
                }
            }
            Write-Host "[+] Verifiers ZIP verified ($($vEntries.Count) entries)." -ForegroundColor Green
        } finally {
            $vZipArchive.Dispose()
        }
    }

    $sumsFile = Join-Path $FullOutDir "SHA256SUMS-windows-x86_64.txt"
    $artifacts = @($MsiOut, $ZipOut)
    if ($VerifiersZipCreated) {
        $artifacts += $VerifiersZipOut
    }
    $lines = @()
    foreach ($art in $artifacts) {
        $hash = (Get-FileHash -Path $art -Algorithm SHA256).Hash.ToLowerInvariant()
        $lines += "$hash  $(Split-Path -Leaf $art)"
    }
    [System.IO.File]::WriteAllLines($sumsFile, $lines, (New-Object System.Text.UTF8Encoding($false)))

    Write-Host "[+] Windows MSI & portable ZIP ready:" -ForegroundColor Green
    Write-Host "    MSI : $MsiOut" -ForegroundColor Green
    Write-Host "    ZIP : $ZipOut" -ForegroundColor Green
    if ($VerifiersZipCreated) {
        Write-Host "    VER : $VerifiersZipOut" -ForegroundColor Green
    }
    Write-Host "    SUM : $sumsFile" -ForegroundColor Green
} finally {
    Remove-Item -Recurse -Force $StageRoot -ErrorAction SilentlyContinue
    if ($tempPfxPath -and (Test-Path $tempPfxPath)) {
        Remove-Item -Force $tempPfxPath -ErrorAction SilentlyContinue
    }
}
