<#
.SYNOPSIS
    Provisions all 8 formal verification ecosystems and optionally compiles the native Rust
    multi-prover verification engine (`rust/arxiv-verifier-engine`) without mutating Windows
    Registry keys or persistent global PATH.

.DESCRIPTION
    Covers:
      1. Lean 4 + Lake + CSLib + SciLean + PaperLib
      2. Rocq 9.3 + MathComp 2.6.0 + Opam/Dune + rocqchk (hardened offline Docker image)
      3. Isabelle2026/HOL + Archive of Formal Proofs (AFP) + isabelle build (Docker image)
      4. F* + Z3 + Low* / HACL* refinements (user cache)
      5. Dafny + Z3 + Python/Rust extraction (user cache / dotnet tools)
      6. Verus + Z3 4.16.0 (user cache)
      7. Kani (CBMC symbolic Rust model checker, Docker image)
      8. Charon + Aeneas -> Lean 4.36.0 + Mathlib + Lake (Docker image)
#>
[CmdletBinding()]
param(
    [string]$Backends = "all",
    [switch]$SkipDocker,
    [switch]$ForceRebuildDocker,
    [switch]$BuildRustEngine,
    [switch]$EmitFormalSuites
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Push-Location $RepoRoot

try {
    Write-Host "[provision_verifiers.ps1] Repo root: $RepoRoot"
    $env:PYTHONPATH = Join-Path $RepoRoot "src"

    $pyArgs = @("arixv_to_code.py", "--provision-verifiers", "--formal-backends", $Backends)
    if ($SkipDocker) {
        Write-Host "[provision_verifiers.ps1] Skipping Docker image builds (-SkipDocker)."
        $pyCode = "import json, sys; from arxiv_to_code.verifier_provisioner import provision_verifiers; print(json.dumps(provision_verifiers(backends=sys.argv[1], build_docker=False), indent=2))"
        python -c $pyCode $Backends
    } elseif ($ForceRebuildDocker) {
        $pyCode = "import json, sys; from arxiv_to_code.verifier_provisioner import provision_verifiers; print(json.dumps(provision_verifiers(backends=sys.argv[1], build_docker=True, force_rebuild_docker=True), indent=2))"
        python -c $pyCode $Backends
    } else {
        python @pyArgs
    }
    if ($LASTEXITCODE -ne 0) {
        throw "Python verifier provisioning failed with exit code $LASTEXITCODE"
    }

    if ($BuildRustEngine) {
        $crateManifest = Join-Path $RepoRoot "rust\arxiv-verifier-engine\Cargo.toml"
        if (Test-Path $crateManifest) {
            Write-Host "[provision_verifiers.ps1] Building pure-Rust arxiv-verifier-engine..."
            $vcVarsCandidates = @(
                "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat",
                "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat",
                "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
            )
            $vcVars = $vcVarsCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
            if ($vcVars) {
                cmd /c "`"$vcVars`" >nul && cargo build --release --manifest-path `"$crateManifest`""
            } else {
                cargo build --release --manifest-path $crateManifest
            }
            if ($LASTEXITCODE -ne 0) {
                throw "Rust verifier engine build failed with exit code $LASTEXITCODE"
            }
        }
    }

    if ($EmitFormalSuites) {
        $engineBin = Join-Path $RepoRoot "rust\arxiv-verifier-engine\target\release\arxiv-verifier-engine.exe"
        if (Test-Path $engineBin) {
            $formalRoot = Join-Path $RepoRoot "formal"
            & $engineBin emit-suites --output-dir $formalRoot --arxiv-id 2608.15888
            if ($LASTEXITCODE -ne 0) {
                throw "emit-suites failed with exit code $LASTEXITCODE"
            }
        }
    }

    Write-Host "[provision_verifiers.ps1] Final verifier status:"
    python arixv_to_code.py --verifier-status
} finally {
    Pop-Location
}
