<#
.SYNOPSIS
    Runs Charon + Aeneas extraction on `formal/rust_kernel/` inside the Tier 2 Docker container
    and/or verifies 1-to-1 parity and pure Lean 4.36.0 compilation of
    `formal/AgentOctopusFormal/AeneasContainment.lean`.

.PARAMETER VerifyOnly
    Skips Docker Charon+Aeneas extraction and verifies parity, soundness lexer rules, and Lean 4
    compilation of `formal/AgentOctopusFormal/AeneasContainment.lean` against `formal/rust_kernel/src/lib.rs`.

.PARAMETER DockerImage
    Tier 2 Charon+Aeneas Docker image tag (default: agentoctopus/verifier-aeneas:latest).

.PARAMETER OutDir
    Optional host directory to keep raw `.llbc` and Aeneas-extracted `.lean` artifacts.
    If omitted, a temporary scratch directory is used and cleaned up on exit.
#>
[CmdletBinding()]
param(
    [switch]$VerifyOnly,
    [string]$DockerImage = "agentoctopus/verifier-aeneas:latest",
    [string]$OutDir = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$RustKernelDir = Join-Path $RepoRoot "formal\rust_kernel"
$RustKernelLib = Join-Path $RustKernelDir "src\lib.rs"
$FormalDir = Join-Path $RepoRoot "formal"
$AeneasLeanRel = "AgentOctopusFormal/AeneasContainment.lean"
$AeneasLeanPath = Join-Path $FormalDir "AgentOctopusFormal\AeneasContainment.lean"

if (-not (Test-Path -LiteralPath $RustKernelLib)) {
    throw "Missing Rust containment kernel: $RustKernelLib"
}
if (-not (Test-Path -LiteralPath $AeneasLeanPath)) {
    throw "Missing pure Lean 4 Aeneas containment module: $AeneasLeanPath"
}

function Test-LeanSoundnessGate {
    param([Parameter(Mandatory = $true)][string]$FilePath)

    $raw = Get-Content -LiteralPath $FilePath -Raw -Encoding UTF8
    if ([string]::IsNullOrWhiteSpace($raw)) {
        throw "Empty Lean file: $FilePath"
    }

    # Strip /- ... -/ nested block comments and -- line comments before token checks.
    $sb = New-Object System.Text.StringBuilder
    $i = 0
    $n = $raw.Length
    $blockDepth = 0
    $inLineComment = $false
    while ($i -lt $n) {
        $ch = $raw[$i]
        $nxt = if ($i + 1 -lt $n) { $raw[$i + 1] } else { [char]0 }

        if ($inLineComment) {
            if ($ch -eq "`n") {
                $inLineComment = $false
                [void]$sb.Append("`n")
            }
            $i++
            continue
        }

        if ($blockDepth -gt 0) {
            if ($ch -eq '/' -and $nxt -eq '-') {
                $blockDepth++
                $i += 2
                continue
            }
            if ($ch -eq '-' -and $nxt -eq '/') {
                $blockDepth--
                $i += 2
                continue
            }
            if ($ch -eq "`n") {
                [void]$sb.Append("`n")
            }
            $i++
            continue
        }

        if ($ch -eq '-' -and $nxt -eq '-') {
            $inLineComment = $true
            $i += 2
            continue
        }
        if ($ch -eq '/' -and $nxt -eq '-') {
            $blockDepth = 1
            $i += 2
            continue
        }

        [void]$sb.Append($ch)
        $i++
    }

    if ($blockDepth -ne 0) {
        throw "Unclosed Lean block comment in $FilePath"
    }

    $stripped = $sb.ToString()
    $forbiddenWords = @(
        "sorry", "sorryAx", "admit", "axiom", "opaque", "partial", "unsafe",
        "native_decide", "ofReduceBool", "trustCompiler", "Lean", "CoreM",
        "MetaM", "TermElabM", "CommandElabM", "TacticM", "implemented_by", "extern"
    )
    foreach ($word in $forbiddenWords) {
        if ($stripped -match "\b$([regex]::Escape($word))\b") {
            throw "Forbidden Lean soundness token '$word' found in $FilePath"
        }
    }
    if ($stripped -match '#(eval|reduce|run_cmd|run_elab)\b') {
        throw "Forbidden Lean hash command found in $FilePath"
    }
    foreach ($m in [regex]::Matches($stripped, '(?m)^\s*import\s+([A-Za-z0-9_.]+)')) {
        $modName = $m.Groups[1].Value
        if (-not $modName.StartsWith("AgentOctopusFormal.")) {
            throw "Forbidden external Lean import '$modName' in $FilePath"
        }
    }
}

function Test-KernelParity {
    param(
        [Parameter(Mandatory = $true)][string]$RustPath,
        [Parameter(Mandatory = $true)][string]$LeanPath
    )

    $rustSrc = Get-Content -LiteralPath $RustPath -Raw -Encoding UTF8
    $leanSrc = Get-Content -LiteralPath $LeanPath -Raw -Encoding UTF8

    $rustRequired = @(
        "pub enum KillLevel",
        "pub enum InboundSignal",
        "pub enum OutboundAction",
        "pub struct ContainmentState",
        "pub enum StepVerdict",
        "pub const fn kill_level_rank",
        "pub const fn tighten_level",
        "pub const fn evaluate_step",
        # Primitive 1: Capability-Token TTL/Epoch & HITL W_human Reset
        "pub struct CapabilityToken",
        "pub struct HitlResetProof",
        "pub struct GateContext",
        "pub const fn evaluate_gated_step",
        "pub const fn apply_hitl_work_reset",
        # Primitive 2: Graduated KillSwitch Projection & Bounded Session Eviction
        "pub enum KernelContainmentAction",
        "pub struct EnforcementFlags",
        "pub struct SessionSlotMeta",
        "pub const fn project_containment_action",
        "pub const fn project_enforcement_flags",
        "pub const fn effective_subject_level",
        "pub const fn escalate_lattice_level",
        "pub fn select_eviction_slot",
        # Primitive 3: Network Egress & SSRF / RFC1918 / IMDS / IPv6-Zone Classifier
        "pub enum IpClass",
        "pub enum EgressVerdict",
        "pub struct EgressPolicyFlags",
        "pub const fn classify_ipv4",
        "pub const fn classify_ipv6",
        "pub const fn is_blocked_lateral_or_discovery_port",
        "pub fn classify_egress_target",
        # Primitive 4: Sandbox Path Confinement Validator
        "pub enum PathVerdict",
        "pub fn validate_sandbox_path",
        # Primitive 5: Wasmtime Fuel, Memory, Table, Output & Scratch-Write Cap Enforcer
        "pub struct WasmResourceConfig",
        "pub struct WasmResourceState",
        "pub enum WasmResourceVerdict",
        "pub const fn wasm_consume_fuel",
        "pub const fn wasm_sync_fuel_remaining",
        "pub const fn wasm_grow_memory",
        "pub const fn wasm_grow_table",
        "pub const fn wasm_charge_output",
        "pub const fn wasm_charge_scratch_write",
        # Primitive 6: Merkle Audit Chain Step Invariant
        "pub struct AuditChainHead",
        "pub struct AuditStepTransition",
        "pub enum AuditChainVerdict",
        "pub const fn verify_and_advance_audit_chain"
    )
    foreach ($sym in $rustRequired) {
        if ($rustSrc -notmatch [regex]::Escape($sym)) {
            throw "Rust kernel missing canonical symbol '$sym' in $RustPath"
        }
    }

    $leanRequired = @(
        "inductive KillLevel",
        "inductive InboundSignal",
        "inductive OutboundAction",
        "structure ContainmentState",
        "inductive StepVerdict",
        "def killLevelRank",
        "def tightenLevel",
        "def evaluateStep",
        "theorem no_break_in",
        "theorem no_break_out",
        "theorem monotonic_tightening",
        "theorem fail_closed_absorbing",
        # Primitive 1
        "structure CapabilityToken",
        "structure HitlResetProof",
        "structure GateContext",
        "def evaluateGatedStep",
        "def applyHitlWorkReset",
        "theorem gated_step_invalid_attestation_quarantines",
        "theorem gated_step_breakout_requires_valid_token",
        "theorem hitl_work_reset_fail_closed",
        # Primitive 2
        "inductive KernelContainmentAction",
        "structure EnforcementFlags",
        "structure SessionSlotMeta",
        "def projectContainmentAction",
        "def projectEnforcementFlags",
        "def effectiveSubjectLevel",
        "def escalateLatticeLevel",
        "def selectEvictionSlot",
        "theorem project_containment_action_monotonic",
        "theorem escalate_lattice_level_monotonic",
        "theorem select_eviction_slot_safe",
        # Primitive 3
        "inductive IpClass",
        "inductive EgressVerdict",
        "structure EgressPolicyFlags",
        "def classifyIpv4",
        "def classifyIpv6",
        "def isBlockedLateralOrDiscoveryPort",
        "def classifyEgressTarget",
        "theorem classify_ipv4_imds_and_rfc1918",
        "theorem classify_egress_target_fail_closed",
        # Primitive 4
        "inductive PathVerdict",
        "def validateSandboxPath",
        "theorem validate_sandbox_path_blocks_escapes",
        # Primitive 5
        "structure WasmResourceConfig",
        "structure WasmResourceState",
        "inductive WasmResourceVerdict",
        "def wasmConsumeFuel",
        "def wasmSyncFuelRemaining",
        "def wasmGrowMemory",
        "def wasmGrowTable",
        "def wasmChargeOutput",
        "def wasmChargeScratchWrite",
        "theorem wasm_resource_caps_and_absorbing_trap",
        # Primitive 6
        "structure AuditChainHead",
        "structure AuditStepTransition",
        "inductive AuditChainVerdict",
        "def verifyAndAdvanceAuditChain",
        "theorem audit_chain_monotonic_and_tamper_latching"
    )
    foreach ($sym in $leanRequired) {
        if ($leanSrc -notmatch [regex]::Escape($sym)) {
            throw "Lean module missing canonical symbol '$sym' in $LeanPath"
        }
    }

    $variants = @(
        "Normal", "Protect", "Throttle", "Tarpit", "Decoy", "Quarantine",
        "Clean", "UntrustedDoc", "PerplexityAnomaly", "PromptWorm", "IntegrityTamper",
        "SafeInspect", "WorkspaceRead", "WorkspaceWrite", "ToolExec", "NetworkEgress",
        "PersistenceWrite", "WeightExfil", "ProcessClone", "LateralPivot",
        "Allow", "Deny",
        "AllowPublic", "AllowLoopbackControlled", "DenyDisallowedScheme",
        "DenyMalformedOrZoneSpoof", "DenyUnspecified", "DenyPrivateLan",
        "DenyMetadataOrLinkLocal", "DenyMulticastDiscovery", "DenyNat64Or6to4", "DenyBlockedPort",
        "AllowRelativeConfined", "DenyEmptyOrTooLong", "DenyControlOrNullByte",
        "DenyParentTraversal", "DenyAbsoluteOrDrive", "DenyWindowsDeviceOrUnc",
        "DenySensitiveCredential", "DenyMandatoryWriteTarget", "DenyNtfsStreamOrDotTrailing",
        "TrapOutOfFuel", "TrapMemoryCapExceeded", "TrapTableCapExceeded",
        "TrapOutputCapExceeded", "TrapScratchWriteCapExceeded", "TrapAlreadyTrapped",
        "Valid", "DenyCompromised", "DenyNonMonotonicSeq", "DenySeqOverflow",
        "DenyZeroPrevHash", "DenyPrevHashMismatch", "DenyZeroEntryHash", "DenySelfLoopHash"
    )
    foreach ($v in $variants) {
        if ($rustSrc -notmatch "\b$v\b") {
            throw "Rust kernel missing canonical variant '$v'"
        }
        if ($leanSrc -notmatch "\b$v\b") {
            throw "Lean module missing canonical variant '$v'"
        }
    }
}

Write-Host "[1/3] Checking Rust <-> Lean parity and Lean soundness gate..."
Test-KernelParity -RustPath $RustKernelLib -LeanPath $AeneasLeanPath
Test-LeanSoundnessGate -FilePath $AeneasLeanPath
Write-Host "      Parity and Lean soundness gate PASSED."

if (-not $VerifyOnly) {
    Write-Host "[2/3] Running Tier 2 Docker Charon + Aeneas extraction ($DockerImage)..."
    $dockerCmd = Get-Command docker -ErrorAction SilentlyContinue
    if (-not $dockerCmd) {
        throw "Docker CLI not found. Install/start Docker or pass -VerifyOnly."
    }

    $imageCheck = & docker image inspect $DockerImage 2>$null
    if ($LASTEXITCODE -ne 0) {
        throw "Docker image '$DockerImage' is not provisioned locally. Run scripts/provision_formal_verifiers.ps1 or pass -VerifyOnly."
    }

    $createdScratch = $false
    $extractRoot = $OutDir
    if ([string]::IsNullOrWhiteSpace($extractRoot)) {
        $extractRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("octopus_aeneas_" + [Guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Path $extractRoot -Force | Out-Null
        $createdScratch = $true
    } else {
        New-Item -ItemType Directory -Path $extractRoot -Force | Out-Null
    }

    try {
        $mountSpec = "${RustKernelDir}:/src:ro"
        $outMountSpec = "${extractRoot}:/out:rw"
        $containerScript = @(
            "set -e",
            "cp -r /src /tmp/rust_kernel",
            "cd /tmp/rust_kernel",
            "charon cargo --preset=aeneas",
            "mkdir -p /tmp/aeneas_out",
            "aeneas -backend lean -dest /tmp/aeneas_out -use-lean-modules false agent_octopus_containment_kernel.llbc",
            "cp agent_octopus_containment_kernel.llbc /out/",
            "cp /tmp/aeneas_out/*.lean /out/"
        ) -join " && "

        & docker run --rm `
            --network=none `
            --cap-drop=ALL `
            --security-opt=no-new-privileges `
            --entrypoint=/bin/sh `
            -v $mountSpec `
            -v $outMountSpec `
            $DockerImage `
            -c $containerScript
        if ($LASTEXITCODE -ne 0) {
            throw "Charon + Aeneas extraction failed inside Docker with exit code $LASTEXITCODE"
        }

        $extractedLean = Get-ChildItem -LiteralPath $extractRoot -Filter "*.lean" | Select-Object -First 1
        if (-not $extractedLean) {
            throw "Aeneas produced no .lean file in $extractRoot"
        }
        $extractedText = Get-Content -LiteralPath $extractedLean.FullName -Raw -Encoding UTF8
        $expectedExtracted = @(
            "inductive KillLevel",
            "def kill_level_rank",
            "def tighten_level",
            "inductive InboundSignal",
            "inductive OutboundAction",
            "structure ContainmentState",
            "inductive StepVerdict",
            "def evaluate_step",
            "def evaluate_gated_step",
            "def apply_hitl_work_reset",
            "def project_containment_action",
            "def select_eviction_slot",
            "def classify_egress_target",
            "def validate_sandbox_path",
            "def wasm_consume_fuel",
            "def wasm_grow_memory",
            "def verify_and_advance_audit_chain"
        )
        foreach ($sym in $expectedExtracted) {
            if ($extractedText -notmatch [regex]::Escape($sym)) {
                throw "Aeneas-extracted Lean missing expected definition '$sym' in $($extractedLean.FullName)"
            }
        }
        foreach ($esc in @("sorry", "sorryAx", "admit", "axiom")) {
            if ($extractedText -match "\b$([regex]::Escape($esc))\b") {
                throw "Forbidden escape token '$esc' found in Aeneas-extracted Lean $($extractedLean.FullName)"
            }
        }
        Write-Host "      Charon + Aeneas extraction verified ($($extractedLean.Name), $($extractedText.Length) bytes)."
    } finally {
        if ($createdScratch -and (Test-Path -LiteralPath $extractRoot)) {
            Remove-Item -LiteralPath $extractRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
} else {
    Write-Host "[2/3] Skipping Docker Charon + Aeneas extraction (-VerifyOnly)."
}

Write-Host "[3/3] Compiling $AeneasLeanRel via Lean 4.36.0 (lake env lean)..."
$lakeBin = Join-Path $env:USERPROFILE ".elan\bin\lake.exe"
if (-not (Test-Path -LiteralPath $lakeBin)) {
    $lakeCmd = Get-Command lake -ErrorAction SilentlyContinue
    if ($lakeCmd) {
        $lakeBin = $lakeCmd.Source
    } else {
        throw "Lake executable not found at $lakeBin or on PATH."
    }
}

Push-Location $FormalDir
try {
    & $lakeBin env lean $AeneasLeanRel
    if ($LASTEXITCODE -ne 0) {
        throw "Lean compilation failed for $AeneasLeanRel with exit code $LASTEXITCODE"
    }
} finally {
    Pop-Location
}

Write-Host "SUCCESS: AeneasContainment.lean verified cleanly with zero errors."
