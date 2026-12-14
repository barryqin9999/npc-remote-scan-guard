param(
    [Parameter(Mandatory = $false)]
    [ValidateSet('Status', 'Expand', 'Restore')]
    [string]$Action = 'Status',
    [ValidateRange(4, 128)]
    [int]$TargetMiB = 32,
    [string]$BackupPath = (Join-Path (Split-Path $PSScriptRoot -Parent) 'rdpcorets_maxsize.backup.json')
)

$ErrorActionPreference = 'Stop'
$channel = 'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational'

function Assert-Admin {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Administrator privileges are required to query or modify RdpCoreTS/Operational log size.'
    }
}

function Get-CurrentMaxSizeBytes {
    $out = & "$env:SystemRoot\System32\wevtutil.exe" gl $channel 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "wevtutil gl failed (exit $LASTEXITCODE): $($out -join ' ')"
    }
    $line = $out | Where-Object { $_ -match '^\s*maxSize:\s*(\d+)\s*$' } | Select-Object -First 1
    if (-not $line) {
        throw "Unable to parse maxSize from wevtutil output."
    }
    return [int64]$Matches[1]
}

Assert-Admin
$currentBytes = Get-CurrentMaxSizeBytes

if ($Action -eq 'Status') {
    [pscustomobject]@{
        channel          = $channel
        current_bytes    = $currentBytes
        current_mib      = [math]::Round($currentBytes / 1MB, 2)
        backup_exists    = (Test-Path -LiteralPath $BackupPath)
        backup_path      = $BackupPath
    } | ConvertTo-Json
    exit 0
}

if ($Action -eq 'Expand') {
    $targetBytes = [int64]$TargetMiB * 1024 * 1024
    if (-not (Test-Path -LiteralPath $BackupPath)) {
        $backupDir = Split-Path -Path $BackupPath -Parent
        if ($backupDir -and -not (Test-Path -LiteralPath $backupDir)) {
            New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
        }
        $backupObj = [pscustomobject]@{
            channel                = $channel
            original_maxsize_bytes = $currentBytes
            captured_utc           = [DateTime]::UtcNow.ToString('o')
        }
        $json = $backupObj | ConvertTo-Json -Depth 4
        [IO.File]::WriteAllText($BackupPath, $json, (New-Object Text.UTF8Encoding($false)))
        Write-Output "Saved original RdpCoreTS maxSize ($currentBytes bytes) to $BackupPath"
    } else {
        Write-Output "Backup already exists at $BackupPath (preserving original value)."
    }

    if ($currentBytes -lt $targetBytes) {
        $out = & "$env:SystemRoot\System32\wevtutil.exe" sl $channel "/ms:$targetBytes" 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "wevtutil sl failed (exit $LASTEXITCODE): $($out -join ' ')"
        }
        $verifiedBytes = Get-CurrentMaxSizeBytes
        if ($verifiedBytes -ne $targetBytes) {
            throw "Post-expand verification failed: expected $targetBytes, got $verifiedBytes"
        }
        Write-Output "Expanded $channel maxSize to $TargetMiB MiB ($verifiedBytes bytes)."
    } else {
        Write-Output "$channel maxSize is already $currentBytes bytes (>= $targetBytes bytes); no change needed."
    }
    exit 0
}

if ($Action -eq 'Restore') {
    if (-not (Test-Path -LiteralPath $BackupPath)) {
        throw "Backup file not found: $BackupPath"
    }
    $backupObj = Get-Content -LiteralPath $BackupPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $origBytes = [int64]$backupObj.original_maxsize_bytes
    if ($origBytes -lt 65536) {
        throw "Invalid original_maxsize_bytes in backup: $origBytes"
    }
    $out = & "$env:SystemRoot\System32\wevtutil.exe" sl $channel "/ms:$origBytes" 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "wevtutil sl restore failed (exit $LASTEXITCODE): $($out -join ' ')"
    }
    $verifiedBytes = Get-CurrentMaxSizeBytes
    if ($verifiedBytes -ne $origBytes) {
        throw "Post-restore verification failed: expected $origBytes, got $verifiedBytes"
    }
    Write-Output "Restored $channel maxSize to original $origBytes bytes."
    exit 0
}
