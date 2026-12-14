param([Parameter(Mandatory=$true)][ValidateSet('rollback','confirm_npc','revert','confirm_guard','arm')][string]$Action,[string]$Mode,[string]$OpId)
$ErrorActionPreference='Stop'
$sandbox=!!$env:NPC_ROLLBACK_SANDBOX_ROOT
$root=if($sandbox){[IO.Path]::GetFullPath($env:NPC_ROLLBACK_SANDBOX_ROOT)}else{'C:\nps\nps_client'}
$statePath=Join-Path $root 'rollback_state.json'

function Save-State($s){
 $s.updated_utc=[DateTime]::UtcNow.ToString('o')
 $tmp=Join-Path $root ('.state-'+[guid]::NewGuid().ToString('N'))
 $bytes=(New-Object Text.UTF8Encoding($false)).GetBytes(($s|ConvertTo-Json -Depth 8))
 try{
  $fs=[IO.File]::Open($tmp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  try{$fs.Write($bytes,0,$bytes.Length);$fs.Flush($true)}finally{$fs.Dispose()}
  if(Test-Path -LiteralPath $statePath){[IO.File]::Replace($tmp,$statePath,($tmp+'.bak'));Remove-Item -LiteralPath ($tmp+'.bak') -Force}
  else{[IO.File]::Move($tmp,$statePath)}
 }finally{if(Test-Path -LiteralPath $tmp){Remove-Item -LiteralPath $tmp -Force}}
}
function Task-Name($m){if($m -eq 'npc'){'NpcRollback'}else{'NpcGuardModeRevert'}}
function Mock($s){Add-Content -LiteralPath (Join-Path $root 'mock-actions.log') -Value $s}
function Stop-Guard{
 if($sandbox){Mock 'stop NpcGuard';return}
 $v=Get-Service NpcGuard -ErrorAction SilentlyContinue
 if($v -and $v.Status -ne 'Stopped'){Stop-Service NpcGuard;$v.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(15))}
}
function Delete-Task($m){
 $n=Task-Name $m
 if($sandbox){$p=Join-Path $root ($n+'.task');if(Test-Path -LiteralPath $p){Remove-Item -LiteralPath $p -Force};Mock "delete $n"}
 elseif(Get-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue){Unregister-ScheduledTask -TaskName $n -Confirm:$false}
}

$mutex=$null;$locked=$false
try{
 if(!(Test-Path -LiteralPath $root -PathType Container)){throw 'Rollback root does not exist'}
 try{
  $created=$false
  if($sandbox){$mutex=New-Object Threading.Mutex($false,'Global\NpcRollbackMutex')}
  else{
   $acl=New-Object Security.AccessControl.MutexSecurity
   $acl.SetSecurityDescriptorSddlForm('D:P(A;;GA;;;SY)(A;;GA;;;BA)')
   $mutex=New-Object Threading.Mutex($false,'Global\NpcRollbackMutex',[ref]$created,$acl)
   if(!$created){
    # Verify existing mutex is owned by SYSTEM or Administrators to prevent low-priv squatting
    $owner=$mutex.GetAccessControl().GetOwner([Security.Principal.SecurityIdentifier]).Value
    if($owner -notin @('S-1-5-18','S-1-5-32-544')){throw "Unexpected Global\NpcRollbackMutex owner: $owner"}
   }
  }
 }catch [UnauthorizedAccessException]{
  $p=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
  if(!$sandbox -or $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw}
  $mutex=New-Object Threading.Mutex($false,'Local\NpcRollbackMutex')
 }
 try{$locked=$mutex.WaitOne(30000)}catch [Threading.AbandonedMutexException]{$locked=$true}
 if(!$locked){throw 'Timed out waiting for Global\NpcRollbackMutex (30s)'}

 $s=if(Test-Path -LiteralPath $statePath){Get-Content -LiteralPath $statePath -Raw -Encoding UTF8|ConvertFrom-Json}else{$null}
 if($Action -eq 'arm'){
  if($Mode -notin @('npc','guard_mode')){throw 'Mode must be npc or guard_mode'}
  if($s -and $s.state -in @('armed','in_progress')){throw 'An operation is already active'}
  $id=[guid]::NewGuid().ToString();$name=Task-Name $Mode
  # Register scheduled task FIRST so a crash never leaves an 'armed' state without a scheduled task
  if($sandbox){Set-Content -LiteralPath (Join-Path $root ($name+'.task')) -Value $id;Mock "create $name"}
  else{
   $wrapper=if($Mode -eq 'npc'){'Rollback-NPC.cmd'}else{'Revert-GuardMode.cmd'};$path=Join-Path $PSScriptRoot $wrapper
   $act=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument "/c `"`"$path`" $id`""
   $trigger=New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(15);$settings=New-ScheduledTaskSettingsSet -StartWhenAvailable
   $principal=New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
   Register-ScheduledTask -TaskName $name -Action $act -Trigger $trigger -Settings $settings -Principal $principal -Force|Out-Null
  }
  try{
   $s=[pscustomobject]@{op_id=$id;mode=$Mode;state='armed';updated_utc='';details=@{}}
   Save-State $s
  }catch{Delete-Task $Mode;throw}
  Write-Output "Armed $Mode $id";exit 0
 }

 $expected=if($Action -in @('rollback','confirm_npc')){'npc'}else{'guard_mode'}
 if(!$s -or $s.mode -ne $expected){throw "No matching $expected operation"}
 if($OpId -and $OpId -ne $s.op_id){throw 'Stale operation ID'}
 if($Action -in @('confirm_npc','confirm_guard')){
  if($s.state -in @('rolled_back','reverted')){Write-Output 'Rollback already completed; confirmation cannot interrupt it.';exit 10}
  if($s.state -eq 'confirmed'){Write-Output 'Already confirmed';exit 0}
  if($s.state -ne 'armed'){throw "Cannot confirm state $($s.state)"}
  Delete-Task $expected;$s.state='confirmed';Save-State $s;Write-Output 'Confirmed';exit 0
 }

 if($s.state -in @('rolled_back','reverted','confirmed')){Write-Output "Already $($s.state)";exit 0}
 if($s.state -notin @('armed','in_progress')){throw 'Invalid state'}
 $s.state='in_progress';Save-State $s
 if($sandbox -and $env:NPC_ROLLBACK_TEST_DELAY_MS){Start-Sleep -Milliseconds ([int]$env:NPC_ROLLBACK_TEST_DELAY_MS)}

 if($Action -eq 'rollback'){
  Stop-Guard
  if($sandbox){Mock 'stop Npc';if($env:NPC_ROLLBACK_MOCK_STOP_TIMEOUT -eq '1'){Mock 'taskkill Npc'}}
  else{
   $svc=Get-Service Npc
   if($svc.Status -ne 'Stopped'){
    Stop-Service Npc -NoWait
    try{$svc.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(15))}
    catch{
     $wmi=Get-CimInstance Win32_Service -Filter "Name='Npc'";if(!$wmi.ProcessId){throw}
     & "$env:SystemRoot\System32\taskkill.exe" /PID $wmi.ProcessId /F|Out-Null
     if($LASTEXITCODE -ne 0){throw 'taskkill failed'}
     $svc.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(15))
    }
   }
  }
  $backup=Join-Path $root 'npc.exe.original';$target=Join-Path $root 'npc.exe'
  $hash=if($sandbox){(Get-Content -LiteralPath (Join-Path $root 'npc.exe.original.sha256') -Raw).Trim()}else{'CAB0376EC4E149F5242729BB3B5702772456BED3A601CE57BF0511196F5A5C6F'}
  if($hash -notmatch '^[0-9A-Fa-f]{64}$' -or (Get-FileHash -LiteralPath $backup -Algorithm SHA256).Hash -ne $hash){throw 'Original backup SHA-256 mismatch'}
  $tmp=Join-Path $root ('.npc-'+[guid]::NewGuid().ToString('N'))
  try{
   Copy-Item -LiteralPath $backup -Destination $tmp
   if((Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash -ne $hash){throw 'Copy hash mismatch'}
   [IO.File]::Replace($tmp,$target,($tmp+'.bak'));Remove-Item -LiteralPath ($tmp+'.bak') -Force
  }finally{if(Test-Path -LiteralPath $tmp){Remove-Item -LiteralPath $tmp -Force}}
  if($sandbox){Mock 'start Npc'}else{Start-Service Npc;(Get-Service Npc).WaitForStatus('Running',[TimeSpan]::FromSeconds(30))}
  Delete-Task 'npc';$s.state='rolled_back'
 }else{
  $ok=$false
  if($sandbox){Mock 'cli mode observe --json';$ok=$env:NPC_ROLLBACK_MOCK_CLI_FAIL -ne '1'}
  else{
   try{
    $guardBin=Join-Path 'C:\nps\nps_guard' 'npc-guard.exe'
    $p=Start-Process -FilePath $guardBin -ArgumentList 'mode observe --json' -PassThru -WindowStyle Hidden
    if($p.WaitForExit(10000)){$ok=$p.ExitCode -eq 0}else{$p.Kill();$p.WaitForExit()}
   }catch{$ok=$false}
  }
  $configPath=if($sandbox){Join-Path $root 'npc-guard.json'}else{Join-Path 'C:\nps\nps_guard' 'npc-guard.json'}
  if(!$ok){
   try{
    $cfg=Get-Content -LiteralPath $configPath -Raw -Encoding UTF8|ConvertFrom-Json
    if(!$cfg.PSObject.Properties['mode']){throw 'Missing mode in guard config'}
    if($cfg.mode -ne 'observe'){
     $cfg.mode='observe'
     $configTmp=Join-Path (Split-Path -Parent $configPath) ('.guard-config-'+[guid]::NewGuid().ToString('N'))
     try{
      $bytes=(New-Object Text.UTF8Encoding($false)).GetBytes(($cfg|ConvertTo-Json -Depth 100))
      $fs=[IO.File]::Open($configTmp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
      try{$fs.Write($bytes,0,$bytes.Length);$fs.Flush($true)}finally{$fs.Dispose()}
      [IO.File]::Replace($configTmp,$configPath,($configTmp+'.bak'));Remove-Item -LiteralPath ($configTmp+'.bak') -Force
     }finally{if(Test-Path -LiteralPath $configTmp){Remove-Item -LiteralPath $configTmp -Force}}
    }
   }finally{Stop-Guard}
  }
  $persisted=Get-Content -LiteralPath $configPath -Raw -Encoding UTF8|ConvertFrom-Json
  if($persisted.mode -cne 'observe'){throw 'Guard observe mode was not persisted; rollback remains retryable'}
  Delete-Task 'guard_mode';$s.details=@{cli_success=$ok};$s.state='reverted'
 }
 Save-State $s;Write-Output "Completed: $($s.state)";exit 0
}catch{[Console]::Error.WriteLine($_.Exception.ToString());exit 1}
finally{if($locked){$mutex.ReleaseMutex()};if($mutex){$mutex.Dispose()}}
