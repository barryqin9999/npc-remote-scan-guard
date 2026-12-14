param(
    [string]$NpsRoot = 'C:\nps'
)

$ErrorActionPreference = 'Stop'

$p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Administrator privileges are required to enable enforce mode.'
}

$guardDir   = Join-Path $NpsRoot 'nps_guard'
$scriptsDir = Join-Path $guardDir 'scripts'
$guardExe   = Join-Path $guardDir 'npc-guard.exe'

$svcGuard = Get-Service -Name 'NpcGuard' -ErrorAction SilentlyContinue
if (-not $svcGuard -or $svcGuard.Status -ne 'Running') {
    throw 'NpcGuard service is not running.'
}

$preRaw = & $guardExe status --json
if ($LASTEXITCODE -ne 0) { throw "Failed to query NpcGuard status: $preRaw" }
Write-Output "Pre-switch status: $preRaw"

# 1. Arm 15-minute policy revert task (NEVER kills npc.exe!)
& (Join-Path $scriptsDir 'Arm-RollbackTask.cmd') guard_mode
if ($LASTEXITCODE -ne 0) { throw 'Failed to arm 15-minute NpcGuardModeRevert task; aborting.' }
Write-Output '15-minute NpcGuardModeRevert safety timer is ARMED.'

# 2. Hot-switch to enforce mode via Admin Pipe
$modeOut = & $guardExe mode enforce --json
if ($LASTEXITCODE -ne 0) { throw "Failed to switch to enforce mode: $modeOut" }
Write-Output "Mode switch result: $modeOut"

$postRaw = & $guardExe status --json
Write-Output "Post-switch status: $postRaw"
Write-Output ""
Write-Output "===================================================================="
Write-Output "ENFORCE MODE IS ACTIVE. 15-MINUTE AUTO-REVERT TIMER IS ACTIVE!"
Write-Output "1. Verify legitimate external RDP login works (and blocked test IP is dropped)."
Write-Output "2. Once verified, cancel the revert timer within 15 minutes by running:"
Write-Output "   $scriptsDir\Confirm-GuardMode.cmd"
Write-Output "===================================================================="
exit 0
