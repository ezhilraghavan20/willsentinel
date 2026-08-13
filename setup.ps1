# One-time setup for WillSentinel.
# Creates .env files for backend/frontend/collector if they don't exist yet,
# and -- critically -- generates ONE shared secret and writes it into both
# the backend's COLLECTOR_API_KEY and the collector's WILLSENTINEL_COLLECTOR_KEY,
# so they can never mismatch the way they did when set up by hand.
#
# Usage: right-click this file -> "Run with PowerShell". Safe to run multiple
# times -- it won't overwrite a .env that already exists.

function New-RandomSecret {
    -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 32 | ForEach-Object { [char]$_ })
}

$root = $PSScriptRoot
$sharedCollectorKey = New-RandomSecret
$jwtSecret = New-RandomSecret

# --- Backend .env ---
$backendEnv = Join-Path $root "backend\.env"
if (-not (Test-Path $backendEnv)) {
    @"
WILLSENTINEL_ADMIN_USER=admin
WILLSENTINEL_ADMIN_PASSWORD=change-me-now
JWT_SECRET=$jwtSecret
ACCESS_TOKEN_EXPIRE_MINUTES=480
COLLECTOR_API_KEY=$sharedCollectorKey
STORAGE_BACKEND=memory
ENFORCEMENT_BACKEND=local
FLOW_RETENTION_HOURS=72
ALLOWED_ORIGINS=http://localhost:5173
"@ | Out-File -FilePath $backendEnv -Encoding utf8 -NoNewline
    Write-Host "Created backend\.env" -ForegroundColor Green
} else {
    Write-Host "backend\.env already exists -- skipped (delete it first if you want a fresh one)" -ForegroundColor Yellow
}

# --- Collector .env ---
# Read the actual key the backend ended up with (in case backend\.env already
# existed from before) so the collector always matches whatever the backend has.
$collectorEnv = Join-Path $root "collector\.env"
$backendKeyLine = Get-Content $backendEnv | Where-Object { $_ -match "^COLLECTOR_API_KEY=" }
$actualKey = ($backendKeyLine -split "=", 2)[1]

if (-not (Test-Path $collectorEnv)) {
    @"
WILLSENTINEL_BACKEND_URL=http://localhost:8000
WILLSENTINEL_COLLECTOR_KEY=$actualKey
WILLSENTINEL_POLL_INTERVAL=5
"@ | Out-File -FilePath $collectorEnv -Encoding utf8 -NoNewline
    Write-Host "Created collector\.env (key matched to backend's)" -ForegroundColor Green
} else {
    Write-Host "collector\.env already exists -- skipped." -ForegroundColor Yellow
    Write-Host "If you're getting 401 errors, manually check that its WILLSENTINEL_COLLECTOR_KEY" -ForegroundColor Yellow
    Write-Host "matches backend\.env's COLLECTOR_API_KEY exactly: $actualKey" -ForegroundColor Yellow
}

# --- Frontend .env ---
$frontendEnv = Join-Path $root "frontend\.env"
if (-not (Test-Path $frontendEnv)) {
    "VITE_BACKEND_URL=http://localhost:8000" | Out-File -FilePath $frontendEnv -Encoding utf8 -NoNewline
    Write-Host "Created frontend\.env" -ForegroundColor Green
} else {
    Write-Host "frontend\.env already exists -- skipped" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "Setup complete." -ForegroundColor Cyan
Write-Host "Default login: admin / change-me-now (change this in backend\.env if you want)" -ForegroundColor Cyan
Write-Host ""
Write-Host "Next: install dependencies, then use the start-*.ps1 scripts to run each service." -ForegroundColor Cyan
Write-Host "  cd backend    && pip install -r requirements.txt --break-system-packages"
Write-Host "  cd frontend   && npm install"
Write-Host "  cd collector  && pip install -r requirements.txt --break-system-packages"
Write-Host ""
Read-Host "Press Enter to exit"
