param(
    [string]$OutDir = (Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) "build")
)

$ErrorActionPreference = "Stop"
$srcDir = $PSScriptRoot
$objDir = Join-Path $OutDir "obj\npc-guard"
$outExe = Join-Path $OutDir "npc-guard.exe"
New-Item -ItemType Directory -Force -Path $objDir | Out-Null

# Auto-detect Visual Studio Build Tools / Community / Pro / Enterprise via vswhere
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vcvars = $null
if (Test-Path $vswhere) {
    $vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if ($vsPath) {
        $candidate = Join-Path $vsPath "VC\Auxiliary\Build\vcvars64.bat"
        if (Test-Path $candidate) { $vcvars = $candidate }
    }
}
if (-not $vcvars) {
    throw "Could not locate Visual Studio vcvars64.bat. Install Visual Studio Build Tools with C++ x64 workload."
}

$sources = @(
    "main.cpp",
    "common\types.cpp",
    "engine\mmf_manager.cpp",
    "engine\guard_engine.cpp",
    "storage\state_store.cpp",
    "storage\logger.cpp",
    "service\ddns_resolver.cpp",
    "service\pipe_server.cpp",
    "service\scm_service.cpp",
    "cli\cli_main.cpp"
) | ForEach-Object { "`"$srcDir\$_`"" }

$srcList = $sources -join " "
$cmd = "`"$vcvars`" >nul && cl /nologo /std:c++latest /W4 /WX /O2 /EHsc /MT /DUNICODE /D_UNICODE /DNDEBUG /utf-8 /Fo`"$objDir\\`" /Fe`"$outExe`" $srcList /link advapi32.lib ws2_32.lib wevtapi.lib psapi.lib"

cmd /c $cmd
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host "[PASS] Built $outExe"
