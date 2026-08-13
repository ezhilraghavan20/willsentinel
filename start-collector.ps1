# Starts the WillSentinel collector. No admin privileges strictly required,
# though running as Administrator gets you process-name resolution for
# connections owned by other users/services.
# Usage: right-click this file -> "Run with PowerShell"

$collectorPath = Join-Path $PSScriptRoot "collector"

if (-not (Test-Path $collectorPath)) {
    Write-Host "ERROR: collector folder not found at $collectorPath" -ForegroundColor Red
    Read-Host "Press Enter to exit"
    exit 1
}

cd $collectorPath
Write-Host "WillSentinel collector starting..." -ForegroundColor Green
python collector.py
