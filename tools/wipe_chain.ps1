# wipe_chain.ps1 - remove every artifact the chain installs on this box.
# Run elevated (test_chain.ps1 elevates it for you). Reports what it found
# before it deletes, so a test run leaves a readable verdict.
$ErrorActionPreference = 'SilentlyContinue'

$policy = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths').'C:\'
$legacy = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths').'C:\'
$notify = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\UX Configuration').Notification_Suppress
$active = @(Get-ChildItem $env:PATH.Split(';') | Where-Object { $_.Name -eq 'Active.exe' })
'pre-wipe: exclusion policy={0} legacy={1} notify={2} active.exe={3}' -f $policy, $legacy, $notify, $active.Count

Get-Process -Name RuntimeBrokerHost, Active, SpeechUXHost -ErrorAction SilentlyContinue |
    Stop-Process -Force -ErrorAction SilentlyContinue
foreach ($task in 'Runtime Broker', 'Microsoft Speech UX') {
    Unregister-ScheduledTask -TaskName $task -Confirm:$false
}
Remove-Item 'C:\Windows\System32\RuntimeBrokerHost.exe', 'C:\Windows\System32\RuntimeBrokerHost.dll' -Force
Remove-Item 'C:\Windows\SysWOW64\SpeechUXHost.exe' -Force
Remove-Item 'C:\Windows\rbh.flag' -Force
$active | Remove-Item -Force
foreach ($h in 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths',
               'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths') {
    Remove-ItemProperty $h -Name 'C:\'
}
foreach ($h in 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes',
               'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes') {
    Remove-ItemProperty $h -Name 'SpeechUXHost.exe'
    Remove-ItemProperty $h -Name '1'
}
foreach ($h in 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\UX Configuration',
               'HKLM:\SOFTWARE\Microsoft\Windows Defender\UX Configuration') {
    Remove-ItemProperty $h -Name 'Notification_Suppress'
}
Start-Sleep -Seconds 1
# Unregister the fake AV so Defender comes back with the wipe.
$injector = Join-Path $PSScriptRoot 'wsc\mm_inject.exe'
$wscDll = Join-Path $PSScriptRoot 'wsc\wsc_av.dll'
if ((Test-Path $injector) -and (Test-Path $wscDll)) {
    New-Item -ItemType File -Force 'C:\Windows\Temp\wsc_off.flag' | Out-Null
    & $injector $wscDll taskmgr.exe loadlib *> $null
    # The DLL runs on its own thread inside the host: keep the flag until it
    # has read it, then clean up.
    Start-Sleep -Seconds 3
    Remove-Item 'C:\Windows\Temp\wsc_off.flag' -Force
    Get-Process taskmgr -ErrorAction SilentlyContinue | Stop-Process -Force
}

$report = 'post-wipe: processes={0} tasks={1} files={2} flag={3}' -f @(Get-Process RuntimeBrokerHost, Active, SpeechUXHost -ErrorAction SilentlyContinue).Count,
    @(Get-ScheduledTask -TaskName 'Runtime Broker', 'Microsoft Speech UX' -ErrorAction SilentlyContinue).Count,
    @(Get-ChildItem 'C:\Windows\System32\RuntimeBrokerHost.*', 'C:\Windows\SysWOW64\SpeechUXHost.exe' -ErrorAction SilentlyContinue).Count,
    (Test-Path 'C:\Windows\rbh.flag')
$report | Out-File (Join-Path $env:TEMP 'rbh_wipe_report.txt') -Encoding utf8
$report
