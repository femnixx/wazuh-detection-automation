@echo off
if exist "%~1" (
    del /f /q "%~1"
    echo Removed minidump: %~1
) else (
    echo No dump found at %~1
)
