@echo off
rem Shows what Warden's scans on a schedule do when the computer is shut down
rem under one of them, and is off or asleep while one comes due.
rem Two runs, or three: the first shuts Windows down, and the machine is
rem started by hand.
rem Right-click this file and choose "Run as administrator".
rem It expects warden.exe and warden-service.exe next to it; see schedule-kit.ps1.
rem Only for a virtual machine made for the purpose: it installs a service and
rem shuts the computer down.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0schedule-kit.ps1" %*
set "WARDEN_KIT_CODE=%ERRORLEVEL%"
echo.
pause
exit /b %WARDEN_KIT_CODE%
