# Starts the WillSentinel backend as Administrator.
# Required because real IP blocking (Windows Firewall rules via netsh)
# only works when the process has elevated privileges.
#
# Usage: right-click this file -> "Run with PowerShell"
# Windows will show a UAC prompt -- click "Yes". A new elevated window
# opens and starts the backend automatically.

$backendPath = Join-Path $PSScriptRoot "backend"

if (-not (Test-Path $backendPath)) {
    Write-Host "ERROR: backend folder not found at $backendPath" -ForegroundColor Red
    Read-Host "Press Enter to exit"
    exit 1
}

Write-Host "Launching WillSentinel backend as Administrator..." -ForegroundColor Green
Write-Host "A UAC prompt will appear -- click Yes to continue." -ForegroundColor Yellow

Start-Process powershell -Verb RunAs -ArgumentList @(
    "-NoExit",
    "-Command",
    "cd `"$backendPath`"; Write-Host 'WillSentinel backend (Administrator mode)' -ForegroundColor Green; uvicorn app.main:app --reload --port 8000"
)
