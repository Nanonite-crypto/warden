@echo off
rem Shows that Warden's service, once installed, is started by Windows itself,
rem and scans for a caller without administrator rights with that caller's rights.
rem Two runs, with a restart of Windows between them.
rem Right-click this file and choose "Run as administrator".
rem It expects warden.exe and warden-service.exe next to it; see service-kit.ps1.
rem Only for a virtual machine made for the purpose: it installs a service.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0service-kit.ps1" %*
set "WARDEN_KIT_CODE=%ERRORLEVEL%"
echo.
pause
exit /b %WARDEN_KIT_CODE%
