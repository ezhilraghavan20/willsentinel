# Starts the WillSentinel frontend dev server. No admin privileges needed.
# Usage: right-click this file -> "Run with PowerShell"

$frontendPath = Join-Path $PSScriptRoot "frontend"

if (-not (Test-Path $frontendPath)) {
    Write-Host "ERROR: frontend folder not found at $frontendPath" -ForegroundColor Red
    Read-Host "Press Enter to exit"
    exit 1
}

cd $frontendPath
Write-Host "WillSentinel frontend starting..." -ForegroundColor Green
npm run dev
