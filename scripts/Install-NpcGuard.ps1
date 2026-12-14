<#
.SYNOPSIS
    One-click clean installer for NPC-Guard + patched NPC client on a Windows x64 machine.

.DESCRIPTION
    Installs only the minimal required files (zero legacy logs or extra configs),
    configures minimal logging by default (npc -log_level=3, npc-guard log_level=A),
    expands RdpCoreTS/Operational event log to 32 MiB, configures SCM crash auto-restart
    (5s/15s/60s), and registers both 'Npc' and 'NpcGuard' as Windows Services.

.EXAMPLE
    # Interactive / default install to C:\nps (edit npc.conf afterwards if ServerAddr/VKey omitted)
    .\scripts\Install-NpcGuard.ps1

.EXAMPLE
    # Full unattended install with NPS server address & vkey
    .\scripts\Install-NpcGuard.ps1 -InstallDir "C:\nps" -ServerAddr "203.0.113.10:8024" -VKey "your_vkey_here"
#>
param(
    [string]$InstallDir = "C:\nps",
    [string]$ServerAddr = "",
    [string]$VKey = "",
    [ValidateRange(0, 7)]
    [int]$NpcLogLevel = 3,
    [ValidateSet("observe", "enforce")]
    [string]$Mode = "observe",
    [switch]$SkipNpcService,
    [switch]$NoStart
)

$ErrorActionPreference = "Stop"

# 1. Require Administrator privileges
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Please run this script in an Administrator PowerShell window."
}

# 2. Locate payload directory (supports running from repo/scripts OR directly from extracted portable zip root)
$repoRoot = Split-Path $PSScriptRoot -Parent
if (Test-Path (Join-Path $PSScriptRoot "nps_guard\npc-guard.exe")) {
    $binRoot = $PSScriptRoot
} elseif (Test-Path (Join-Path $repoRoot "bin\nps_guard\npc-guard.exe")) {
    $binRoot = Join-Path $repoRoot "bin"
} elseif (Test-Path (Join-Path $repoRoot "nps_guard\npc-guard.exe")) {
    $binRoot = $repoRoot
} else {
    throw "Cannot locate prebuilt binaries under '$PSScriptRoot' or '$repoRoot\bin'."
}

$srcNpc       = Join-Path $binRoot "nps_client\npc.exe"
$srcGuard     = Join-Path $binRoot "nps_guard\npc-guard.exe"
$srcGuardUi   = Join-Path $binRoot "nps_guard\npc-guard-ui.exe"
$srcNpcConf   = Join-Path $binRoot "nps_client\conf\npc.conf"
$srcGuardJson = Join-Path $binRoot "nps_guard\npc-guard.json"
$scriptNames = @(
    "Set-RdpCoreEventLogSize.ps1",
    "Configure-NpcGuardRecovery.ps1",
    "Enable-EnforceMode.ps1",
    "Uninstall-NpcGuard.ps1",
    "rollback_common.ps1",
    "Arm-RollbackTask.cmd",
    "Rollback-NPC.cmd",
    "Confirm-NPC.cmd",
    "Revert-GuardMode.cmd",
    "Confirm-GuardMode.cmd"
)
$resolvedScripts = @{}
foreach ($sn in $scriptNames) {
    $found = @(
        (Join-Path $PSScriptRoot $sn),
        (Join-Path $binRoot "nps_guard\scripts\$sn")
    ) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if ($found) { $resolvedScripts[$sn] = $found }
}

foreach ($req in @($srcNpc, $srcGuard, $srcGuardUi)) {
    if (-not (Test-Path -LiteralPath $req)) { throw "Missing required binary: $req" }
}

# 3. Prepare clean target directories
$clientDir  = Join-Path $InstallDir "nps_client"
$confDir    = Join-Path $clientDir  "conf"
$guardDir   = Join-Path $InstallDir "nps_guard"
$scriptsDir = Join-Path $guardDir   "scripts"

foreach ($d in @($clientDir, $confDir, $guardDir, $scriptsDir)) {
    New-Item -ItemType Directory -Force -Path $d | Out-Null
}

$dstNpc       = Join-Path $clientDir  "npc.exe"
$dstNpcConf   = Join-Path $confDir    "npc.conf"
$dstGuard     = Join-Path $guardDir   "npc-guard.exe"
$dstGuardUi   = Join-Path $guardDir   "npc-guard-ui.exe"
$dstGuardJson = Join-Path $guardDir   "npc-guard.json"

# 4. Stop existing services before copying binaries
foreach ($svcName in @("NpcGuard", "Npc")) {
    $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -ne "Stopped") {
        Write-Host "[INFO] Stopping existing service: $svcName ..."
        Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue
        try { $svc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(15)) } catch {}
    }
}

# 5. Copy minimal clean files (skip copy if source == destination)
function Copy-IfDifferent($from, $to) {
    if ((Resolve-Path -LiteralPath $from).Path -ne $to) {
        Copy-Item -LiteralPath $from -Destination $to -Force
    }
}

Copy-IfDifferent $srcNpc     $dstNpc
Copy-IfDifferent $srcGuard   $dstGuard
Copy-IfDifferent $srcGuardUi $dstGuardUi
foreach ($sn in $resolvedScripts.Keys) {
    Copy-IfDifferent $resolvedScripts[$sn] (Join-Path $scriptsDir $sn)
}

# Write npc-guard.json (preserve existing user config if present)
if (-not (Test-Path -LiteralPath $dstGuardJson)) {
    if (Test-Path -LiteralPath $srcGuardJson) {
        Copy-IfDifferent $srcGuardJson $dstGuardJson
    } else {
        $defaultCfg = @{
            mode = $Mode
            protected_ports = @(3389)
            log_level = "A"
            log_retention_days = 30
            log_max_total_mib = 32
            threshold_strikes = 5
            strike_window_minutes = 10
            debounce_seconds = 3
            first_ban_hours = 24
            second_ban_days = 7
            max_ban_days = 90
            recurrence_window_hours = 168
            lockout_guard_minutes = 30
            static_whitelist = @()
            ddns_whitelist_domains = @()
            ddns_refresh_seconds = 90
            micro_delay_enabled = $false
            micro_delay_min_ms = 250
            micro_delay_max_ms = 400
            micro_delay_max_slots = 12
            scan_guard_enabled = $true
            scan_short_conn_max_ms = 3000
            scan_window_seconds = 60
            scan_threshold_count = 4
            scan_debounce_ms = 250
            scan_ban_hours = 24
            slow_auth_guard_enabled = $true
            slow_auth_window_hours = 24
            slow_auth_threshold_strikes = 5
            slow_auth_ban_hours = 24
            slow_scan_guard_enabled = $true
            slow_scan_window_hours = 24
            slow_scan_threshold_count = 3
            slow_scan_ban_hours = 24
            dist_scan_guard_enabled = $true
            dist_subnet_window_minutes = 30
            dist_subnet_unique_ips = 3
            dist_subnet_watch_hours = 24
            dist_subnet_ban_hours = 24
            dist_storm_window_seconds = 60
            dist_storm_unique_ips = 10
            dist_storm_hold_minutes = 15
            dist_storm_ip_threshold = 2
        } | ConvertTo-Json -Depth 4
        [IO.File]::WriteAllText($dstGuardJson, $defaultCfg, (New-Object Text.UTF8Encoding($false)))
    }
}
if ($Mode -eq "enforce") {
    $cfgObj = Get-Content -LiteralPath $dstGuardJson -Raw -Encoding UTF8 | ConvertFrom-Json
    $cfgObj.mode = "enforce"
    [IO.File]::WriteAllText($dstGuardJson, ($cfgObj | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding($false)))
}

# Write npc.conf (preserve existing config unless ServerAddr & VKey explicitly passed)
if ($ServerAddr -and $VKey) {
    $confContent = @"
[common]
server_addr=$ServerAddr
conn_type=tcp
vkey=$VKey
auto_reconnection=true
max_conn=200
flow_limit=8000
rate_limit=8000
compress=true
"@
    [IO.File]::WriteAllText($dstNpcConf, $confContent, (New-Object Text.UTF8Encoding($false)))
    Write-Host "[INFO] Wrote $dstNpcConf with provided server_addr and vkey."
} elseif (-not (Test-Path -LiteralPath $dstNpcConf)) {
    if (Test-Path -LiteralPath $srcNpcConf) {
        Copy-IfDifferent $srcNpcConf $dstNpcConf
    } else {
        $tpl = @"
[common]
server_addr=YOUR_NPS_SERVER_IP:8024
conn_type=tcp
vkey=YOUR_CLIENT_VKEY
auto_reconnection=true
max_conn=200
flow_limit=8000
rate_limit=8000
compress=true
"@
        [IO.File]::WriteAllText($dstNpcConf, $tpl, (New-Object Text.UTF8Encoding($false)))
    }
}

# 6. Validate npc-guard.json
$checkOut = & $dstGuard config check --path $dstGuardJson --json
if ($LASTEXITCODE -ne 0) { throw "npc-guard.json validation failed: $checkOut" }

# 7. Expand RdpCoreTS/Operational event log to 32 MiB (with backup)
$evScriptPath = Join-Path $scriptsDir "Set-RdpCoreEventLogSize.ps1"
if (Test-Path -LiteralPath $evScriptPath) {
    & $evScriptPath -Action Expand -TargetMiB 32
}

# 8. Register & start NpcGuard Windows Service (with SCM crash auto-restart 5s/15s/60s)
$svcGuard = Get-Service -Name "NpcGuard" -ErrorAction SilentlyContinue
if (-not $svcGuard) {
    Write-Host "[INFO] Installing Windows Service: NpcGuard ..."
    & $dstGuard service install --json | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to install NpcGuard service (exit $LASTEXITCODE)." }
}
$recoveryScript = Join-Path $scriptsDir "Configure-NpcGuardRecovery.ps1"
if (Test-Path -LiteralPath $recoveryScript) {
    & $recoveryScript -Action Apply -RdpLogMiB 0 | Out-Null
}
if (-not $NoStart) {
    Start-Service -Name "NpcGuard"
    (Get-Service -Name "NpcGuard").WaitForStatus("Running", [TimeSpan]::FromSeconds(20))
    Write-Host "[OK] NpcGuard service is Running."
}

# 9. Register & start Npc Windows Service with minimal logging (-log_level=3)
$npcConfigured = -not ((Get-Content -LiteralPath $dstNpcConf -Raw -Encoding UTF8) -match "YOUR_NPS_SERVER_IP|YOUR_CLIENT_VKEY")
if (-not $SkipNpcService) {
    Write-Host "[INFO] Installing Windows Service: Npc (with -log_level=$NpcLogLevel minimal logging) ..."
    & $dstNpc install "-config=$dstNpcConf" "-log_level=$NpcLogLevel"
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "npc.exe install exited with code $LASTEXITCODE. Check permissions or existing Npc service."
    }
    if (-not $NoStart) {
        if ($npcConfigured) {
            Start-Service -Name "Npc"
            (Get-Service -Name "Npc").WaitForStatus("Running", [TimeSpan]::FromSeconds(20))
            Write-Host "[OK] Npc service is Running."
        } else {
            Write-Warning "npc.conf still contains placeholder values (YOUR_NPS_SERVER_IP / YOUR_CLIENT_VKEY)."
            Write-Warning "Edit '$dstNpcConf' first, then run: Start-Service Npc"
        }
    }
}

Write-Host ""
Write-Host "===================================================================="
Write-Host " NPC-Guard installation complete!"
Write-Host " Install directory : $InstallDir"
Write-Host " Guard mode        : $Mode (minimal log level: A; npc log level: $NpcLogLevel)"
Write-Host " Desktop Console   : $dstGuardUi"
Write-Host ""
if (-not $npcConfigured) {
    Write-Host " [NEXT STEP 1] Edit $dstNpcConf and fill in your NPS server_addr & vkey"
    Write-Host " [NEXT STEP 2] Run: net start Npc"
}
Write-Host " [NEXT STEP]   Launch $dstGuardUi to monitor status, configure whitelist,"
Write-Host "               and switch from 'observe' to 'enforce' when ready."
Write-Host "===================================================================="
