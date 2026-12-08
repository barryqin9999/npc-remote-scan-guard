<#
.SYNOPSIS
    Clean uninstaller for NPC-Guard Windows Service (and optionally Npc Service & Event Log size).
#>
param(
    [string]$InstallDir = (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent),
    [switch]$UninstallNpcService,
    [switch]$RestoreEventLogSize
)

$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Administrator privileges are required to uninstall NPC-Guard."
}

$clientDir  = Join-Path $InstallDir "nps_client"
$guardDir   = Join-Path $InstallDir "nps_guard"
$scriptsDir = Join-Path $guardDir   "scripts"
$guardExe   = Join-Path $guardDir   "npc-guard.exe"
$npcExe     = Join-Path $clientDir  "npc.exe"

# 1. Stop & uninstall NpcGuard service
$svcGuard = Get-Service -Name "NpcGuard" -ErrorAction SilentlyContinue
if ($svcGuard) {
    if ($svcGuard.Status -ne "Stopped") {
        Stop-Service -Name "NpcGuard" -Force
        $svcGuard.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(15))
    }
    if (Test-Path -LiteralPath $guardExe) {
        & $guardExe service uninstall --json | Out-Null
    } else {
        & "$env:SystemRoot\System32\sc.exe" delete NpcGuard | Out-Null
    }
    Write-Host "[OK] Uninstalled NpcGuard service."
} else {
    Write-Host "[INFO] NpcGuard service is not installed."
}

# 2. Optionally stop & uninstall Npc service
if ($UninstallNpcService) {
    $svcNpc = Get-Service -Name "Npc" -ErrorAction SilentlyContinue
    if ($svcNpc) {
        if ($svcNpc.Status -ne "Stopped") {
            Stop-Service -Name "Npc" -Force
            $svcNpc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(15))
        }
        if (Test-Path -LiteralPath $npcExe) {
            & $npcExe uninstall | Out-Null
        } else {
            & "$env:SystemRoot\System32\sc.exe" delete Npc | Out-Null
        }
        Write-Host "[OK] Uninstalled Npc service."
    }
}

# 3. Optionally restore RdpCoreTS/Operational log MaxSize
if ($RestoreEventLogSize) {
    $evScript = Join-Path $scriptsDir "Set-RdpCoreEventLogSize.ps1"
    if (Test-Path -LiteralPath $evScript) {
        & $evScript -Action Restore
    }
}

Write-Host "[DONE] Uninstall completed. Configuration files were preserved."
