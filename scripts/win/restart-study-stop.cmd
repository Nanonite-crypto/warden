@echo off
rem Ends a restart study that is under way: passes on what it has so far,
rem and removes its task and whatever a round left on the machine. Close the
rem window of the study first. Right-click this file and choose "Run as
rem administrator". See restart-study.ps1.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0restart-study.ps1" -Stop
set "WARDEN_KIT_CODE=%ERRORLEVEL%"
echo.
pause
exit /b %WARDEN_KIT_CODE%
