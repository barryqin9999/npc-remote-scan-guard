param(
    [string]$OutDir = (Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) "build")
)

$ErrorActionPreference = "Stop"
$srcDir = $PSScriptRoot
$objDir = Join-Path $OutDir "obj\npc-guard-ui"
$outExe = Join-Path $OutDir "npc-guard-ui.exe"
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

$resFile = Join-Path $objDir "npc-guard-ui.res"
$cmd = "`"$vcvars`" >nul && rc /nologo /fo`"$resFile`" `"$srcDir\npc-guard-ui.rc`" && cl /nologo /std:c++20 /W4 /WX /O2 /EHsc /MT /DUNICODE /D_UNICODE /DNDEBUG /utf-8 /Fo`"$objDir\\`" /Fe`"$outExe`" `"$srcDir\main.cpp`" `"$srcDir\pipe_client.cpp`" `"$resFile`" /link /SUBSYSTEM:WINDOWS /MANIFEST:EMBED /MANIFESTINPUT:`"$srcDir\npc-guard-ui.manifest`" user32.lib gdi32.lib comctl32.lib advapi32.lib"

cmd /c $cmd
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host "[PASS] Built $outExe"
