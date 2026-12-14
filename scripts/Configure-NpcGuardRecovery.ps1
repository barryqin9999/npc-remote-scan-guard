param(
    [Parameter(Mandatory = $false)]
    [ValidateSet('Status', 'Apply')]
    [string]$Action = 'Status',
    [string]$ServiceName = 'NpcGuard',
    [ValidateSet(0, 16, 32, 64)]
    [int]$RdpLogMiB = 32
)

$ErrorActionPreference = 'Stop'

function Assert-Admin {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Administrator privileges are required to configure service recovery.'
    }
}

function Invoke-ScQuery([string[]]$Arguments) {
    $output = & "$env:SystemRoot\System32\sc.exe" @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe $($Arguments -join ' ') failed (exit $LASTEXITCODE): $($output -join ' ')"
    }
    return ($output -join "`n")
}

function Get-RdpLogStatus {
    $channel = 'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational'
    $output = & "$env:SystemRoot\System32\wevtutil.exe" gl $channel 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "wevtutil gl failed (exit $LASTEXITCODE): $($output -join ' ')"
    }
    $line = $output | Where-Object { $_ -match '^\s*maxSize:\s*(\d+)\s*$' } | Select-Object -First 1
    if (-not $line) { throw 'Unable to parse RdpCoreTS/Operational maxSize.' }
    $bytes = [int64]$Matches[1]
    [pscustomobject]@{ channel = $channel; current_bytes = $bytes; current_mib = [math]::Round($bytes / 1MB, 2) }
}

if ($Action -eq 'Status') {
    $failure = Invoke-ScQuery @('qfailure', $ServiceName)
    $failureFlag = Invoke-ScQuery @('qfailureflag', $ServiceName)
    [pscustomobject]@{
        service_name = $ServiceName
        failure_configuration = $failure
        failure_flag_configuration = $failureFlag
        rdp_log = Get-RdpLogStatus
    } | ConvertTo-Json -Depth 5
    exit 0
}

Assert-Admin
Invoke-ScQuery @('failure', $ServiceName, 'reset=', '86400', 'actions=', 'restart/5000/restart/15000/restart/60000') | Write-Output
Invoke-ScQuery @('failureflag', $ServiceName, '1') | Write-Output
if ($RdpLogMiB -gt 0) {
    $logScript = Join-Path $PSScriptRoot 'Set-RdpCoreEventLogSize.ps1'
    if (-not (Test-Path -LiteralPath $logScript -PathType Leaf)) { throw "Missing log sizing script: $logScript" }
    & $logScript -Action Expand -TargetMiB $RdpLogMiB
    if ($LASTEXITCODE -ne 0) { throw "Set-RdpCoreEventLogSize.ps1 failed (exit $LASTEXITCODE)." }
}
Write-Output "Recovery configuration applied to $ServiceName; npc.exe and Npc service were not accessed."
exit 0
