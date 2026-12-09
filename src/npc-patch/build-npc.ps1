<#
.SYNOPSIS
    Builds the patched NPC (v0.26.9) Windows x64 binary from upstream ehang-io/nps + nps-v0.26.9-guard.patch.

.DESCRIPTION
    Uses the pinned git submodule at third_party/nps (ehang-io/nps v0.26.9) or shallow-clones it on demand,
    copies the clean upstream tree to a temporary staging directory so third_party/nps stays untouched,
    applies src/npc-patch/nps-v0.26.9-guard.patch via git apply, runs go vet, and builds npc.exe.

.EXAMPLE
    .\src\npc-patch\build-npc.ps1

.EXAMPLE
    .\src\npc-patch\build-npc.ps1 -OutDir ".\build"
#>
param(
    [string]$OutDir = (Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) "build"),
    [string]$UpstreamRepo = "https://github.com/ehang-io/nps.git",
    [string]$UpstreamTag = "v0.26.9"
)

$ErrorActionPreference = "Stop"

$repoRoot    = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$patchFile   = Join-Path $PSScriptRoot "nps-v0.26.9-guard.patch"
$submoduleDir = Join-Path $repoRoot "third_party\nps"

if (-not (Test-Path -LiteralPath $patchFile)) {
    throw "Patch file not found: $patchFile"
}
if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    throw "Go toolchain not found in PATH. Install Go 1.18+ to build npc.exe."
}
if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    throw "Git not found in PATH."
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$outExe = Join-Path (Resolve-Path -LiteralPath $OutDir).Path "npc.exe"

$stageDir = Join-Path ([System.IO.Path]::GetTempPath()) ("npc_guard_build_" + [Guid]::NewGuid().ToString("N").Substring(0, 8))

try {
    # 1. Obtain clean upstream ehang-io/nps v0.26.9 source
    $hasSubmodule = (Test-Path -LiteralPath (Join-Path $submoduleDir "go.mod"))
    if (-not $hasSubmodule -and (Test-Path -LiteralPath (Join-Path $repoRoot ".gitmodules"))) {
        Write-Host "[INFO] Initializing third_party/nps submodule..."
        git -C $repoRoot submodule update --init --depth 1 third_party/nps
        $hasSubmodule = (Test-Path -LiteralPath (Join-Path $submoduleDir "go.mod"))
    }

    if ($hasSubmodule) {
        Write-Host "[INFO] Staging clean copy from third_party/nps..."
        Copy-Item -LiteralPath $submoduleDir -Destination $stageDir -Recurse -Force
        # Remove submodule .git pointer file so git apply works in standalone directory
        $gitMeta = Join-Path $stageDir ".git"
        if (Test-Path -LiteralPath $gitMeta) {
            Remove-Item -LiteralPath $gitMeta -Recurse -Force
        }
    } else {
        Write-Host "[INFO] Cloning $UpstreamRepo ($UpstreamTag) into staging directory..."
        git clone --depth 1 --branch $UpstreamTag $UpstreamRepo $stageDir
        if ($LASTEXITCODE -ne 0) { throw "Failed to clone $UpstreamRepo ($UpstreamTag)." }
    }

    # 2. Apply unified guard patch
    Write-Host "[INFO] Checking and applying $patchFile ..."
    git -C $stageDir apply --check "$patchFile"
    if ($LASTEXITCODE -ne 0) { throw "git apply --check failed for $patchFile" }
    git -C $stageDir apply "$patchFile"
    if ($LASTEXITCODE -ne 0) { throw "git apply failed for $patchFile" }

    # 3. Vet and build Windows x64 npc.exe
    Push-Location $stageDir
    try {
        $env:GOOS = "windows"
        $env:GOARCH = "amd64"
        $env:CGO_ENABLED = "0"

        Write-Host "[INFO] Running go vet..."
        go vet -composites=false ./client/...
        if ($LASTEXITCODE -ne 0) { throw "go vet failed" }

        Write-Host "[INFO] Building $outExe ..."
        go build -ldflags="-s -w" -o "$outExe" ./cmd/npc
        if ($LASTEXITCODE -ne 0) { throw "go build failed" }
    } finally {
        Pop-Location
    }

    $hash = (Get-FileHash -LiteralPath $outExe -Algorithm SHA256).Hash
    Write-Host "[PASS] Built $outExe"
    Write-Host "       SHA-256: $hash"
} finally {
    if (Test-Path -LiteralPath $stageDir) {
        Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
