@echo off
rem Double-click to run ProcSweep in report-only mode. It asks for admin rights and opens report.html when done.
rem Extra options can be passed on, e.g.  ProcSweep.cmd -Quick
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0ProcSweep.ps1" %*
if errorlevel 1 pause
