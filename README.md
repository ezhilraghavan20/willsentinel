# WillSentinel

Network monitoring and security dashboard for a small organization (20-50 devices).
Real-time connection-level traffic monitoring, threat scoring, admin-controlled IP
blocking, and a set of extra org security utilities — built as an internship
certificate project with a clear upgrade path to real production network hardware.

## What's real right now vs. what's a stub

This matters, so it's stated plainly rather than buried:

| Capability | Status |
|---|---|
| Live connection capture from the collector machine | **Real.** Uses `psutil` to read the OS's actual current connection table. No simulated data. |
| Hybrid threat detection: rule engine + ML anomaly model | **Real.** See "How detection actually works" below. |
| Per-flow detail view with full reasoning, scoring breakdown, geolocation | **Real.** Click any flow row to open it. |
| Admin false-positive feedback loop | **Real.** Marking a flow as a false positive measurably suppresses future scoring for that exact pattern — verified end to end. |
| Severity + threat-type + confidence filtering | **Real.** All three combine on the Live Traffic page. |
| Per-user page access control | **Real.** Enforced server-side (403, not just hidden UI) — verified with an actual restricted user. |
| Per-user device access scoping | **Real.** Restricts dashboard stats, flow lists, and device lists to assigned devices. |
| Access revocation | **Real**, and takes effect on the user's *very next request* — not just their next login. A revoked user with a still-valid token gets rejected immediately. |
| Password breach + strength analysis | **Real.** Breach check via k-anonymity API; strength analysis (entropy, composition, crack-time estimate) computed locally, not a cosmetic meter. |
| IP geolocation | **Real.** Free `ip-api.com` lookups, cached. |
| Dashboard, live updates via WebSocket | **Real.** |
| IP blocking on the machine running the backend (Windows Firewall / iptables) | **Real**, but requires the backend to run as Administrator (Windows) or root (Linux). Without elevated privileges, the block attempt fails loudly rather than pretending to succeed. |
| Org-wide IP blocking via a router/firewall API | **Stub.** No router hardware was available at build time. The interface (`app/services/enforcement.py`, `block_ip_router`) is ready — wire in your router's API or SSH+iptables once you have access. |
| NetFlow/IPFIX ingestion from real switches | **Not built yet**, but the data model (`FlowIn` schema) and ingestion endpoint were designed so a NetFlow listener can be dropped in later without changing the backend, scoring, storage, or dashboard. |
| Firestore storage | **Implemented**, just not the default. Switch `STORAGE_BACKEND=memory` to `firestore` in `.env` once you have Firebase credentials. |

## How detection actually works (read this before claiming "no false positives" anywhere)

WillSentinel uses two detection layers combined, not one black-box score:

**Layer 1 — Rule engine** (`app/services/threat_engine.py`): named, weighted signals
(risky ports, known-bad IP ranges, port scan rate, brute-force rate, data
volume). Each signal contributes points; total score maps to a severity
level. High confidence, because each rule is a well-understood pattern.

**Layer 2 — Anomaly model** (`app/services/anomaly_engine.py`): a scikit-learn
isolation forest trained continuously on this organization's own recent
traffic. It learns what's normal *for this specific network* and flags
statistical outliers the rules don't have a name for. It deliberately stays
silent until it has at least 200 observed flows — it does not guess during
its cold-start period, which avoids the common ML failure mode of flagging
everything on day one.

**Combined** (`app/services/hybrid_scorer.py`): both layers run on every
flow; their scores combine, and the dashboard shows which layer(s)
triggered, with a confidence value distinct from severity.

**On "error-free": no system achieves this**, including this one — that is
a property of intrusion detection as a problem, true of every real security
product (Snort, Suricata, CrowdStrike, Darktrace all publish nonzero false
positive/negative rates, by design and necessity). What's real here instead:
a working **admin feedback loop** — marking a flow as a false positive
suppresses future scoring for that exact (remote IP, threat type) pattern,
verified to actually change scoring behavior, not just log the complaint —
and tunable severity thresholds (`LEVEL_THRESHOLDS` in `threat_engine.py`)
so sensitivity can be adjusted for your risk tolerance.

## Access control model

Two roles: **admin** and **user**. Admins always see and do everything.
Users can be scoped per-account by an admin from the **User Access** page:
- **Page access**: which of Dashboard / Live Traffic / Devices / Org
  Services a user can open. Enforced on the backend (403 if bypassed via
  direct API call), not just hidden in the UI.
- **Device access**: restrict a user to specific devices only, or leave
  unrestricted ("all devices"). Applies to dashboard stats, flow lists, and
  the devices list.
- **Revocation**: flip a user to inactive and their access is cut immediately
  — including any already-issued login token, not just future logins.

## Architecture

```
collector/   Polls live OS connections (psutil) every few seconds, pushes to backend
backend/     FastAPI: auth, threat scoring, storage, IP blocking, WebSocket live feed
frontend/    React + glassmorphism dashboard, green/white theme
```

The collector currently watches **one machine** — the one it runs on — because
real packet capture across 20-50 devices needs either an agent on each device or
a SPAN/mirror port on your network switch, neither of which exist without real
hardware. The architecture supports both upgrade paths without rewriting anything:
run the same collector script on every org machine, or replace it with a NetFlow
listener once you have router/switch access.

## Running it locally on Windows (recommended — launcher scripts)

The root folder includes PowerShell scripts that handle `.env` setup and
Administrator elevation for you, so you don't have to manually right-click
PowerShell or hand-match secret keys between files.

**One-time setup:**
1. Right-click `setup.ps1` → **Run with PowerShell**.
   This creates `backend\.env`, `frontend\.env`, and `collector\.env` with a
   matching, randomly-generated `COLLECTOR_API_KEY` already wired into both
   sides — eliminates the "401 Unauthorized on ingest" mismatch bug.
2. Install dependencies (one time):
   ```powershell
   cd backend   ; pip install -r requirements.txt --break-system-packages
   cd ..\frontend ; npm install
   cd ..\collector ; pip install -r requirements.txt --break-system-packages
   ```

**Every time you want to run it**, from the project root, in order:

1. Right-click **`start-backend-admin.ps1`** → Run with PowerShell.
   A UAC prompt appears — click **Yes**. This is required for IP blocking
   to actually work (Windows Firewall rules need Administrator).
2. Right-click **`start-frontend.ps1`** → Run with PowerShell.
3. Right-click **`start-collector.ps1`** → Run with PowerShell.

Three windows open, one per service. Open http://localhost:5173 and log in
with `admin` / `change-me-now` (or whatever you set in `backend\.env`).

If your system blocks `.ps1` scripts from running ("execution policy" error),
run this once in an admin PowerShell to allow locally-created scripts:
```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

## Running it locally — manual / cross-platform

### Option A — Docker Compose (easiest)

```bash
docker compose up --build
```

Then open http://localhost:5173. Backend runs at http://localhost:8000.

Default login: `admin` / `change-me-now` — **change this** by editing the
environment variables in `docker-compose.yml` before running anywhere but your
own laptop.

Note: for the IP blocking feature to actually work inside Docker on Linux, the
backend container needs `NET_ADMIN` capability (already set in the compose file).
On Windows, Docker containers can't touch the host's Windows Firewall at all —
run the backend natively (Option B) if you want to demo real blocking on Windows.

### Option B — Run natively (recommended for the cert demo, especially for real IP blocking)

**Backend:**
```bash
cd backend
pip install -r requirements.txt
cp .env.example .env   # edit values, especially WILLSENTINEL_ADMIN_PASSWORD
uvicorn app.main:app --reload
```
On Linux, run with `sudo` if you want IP blocking to actually take effect via iptables.
On Windows, run your terminal as Administrator for the same reason with `netsh`.

**Frontend:**
```bash
cd frontend
npm install
cp .env.example .env
npm run dev
```
Open http://localhost:5173.

**Collector:**
```bash
cd collector
pip install -r requirements.txt
cp .env.example .env   # WILLSENTINEL_COLLECTOR_KEY must match backend's COLLECTOR_API_KEY
python collector.py
```
On Linux, `sudo python collector.py` gets you process-name resolution for
connections owned by other users. It runs without sudo too, just with some
process names showing as unavailable.

## Roles

- **Admin** (seeded from `WILLSENTINEL_ADMIN_USER`/`WILLSENTINEL_ADMIN_PASSWORD`):
  full dashboard access, can block/unblock IPs, can create more user accounts.
- **User**: dashboard, live traffic, devices, and org services — everything
  except IP blocking, which is admin-only.

Auth is simple username/password (JWT), intentionally without OTP/email
verification per the project spec — this is a single-org internal tool, not a
public-facing product.

## Upgrading to a real organization deployment

1. **Multiple devices**: install the collector on each of the 20-50 machines,
   give each a unique `WILLSENTINEL_DEVICE_ID`, point them all at the same
   backend URL.
2. **Real network-wide visibility**: once you have access to the org's
   switch/router, replace `collector/collector.py` with a NetFlow/IPFIX
   listener that emits the same `FlowIn` JSON shape to `/api/flows/ingest`.
   Nothing else changes.
3. **Org-wide IP blocking**: implement `block_ip_router()` in
   `backend/app/services/enforcement.py` against your actual router's API
   (pfSense/OPNsense REST, or SSH+iptables to a gateway). Set
   `ENFORCEMENT_BACKEND=router` and `ROUTER_HOST`/`ROUTER_API_KEY` in `.env`.
4. **Real storage**: set up a Firebase project, set `STORAGE_BACKEND=firestore`,
   `FIRESTORE_PROJECT_ID`, and `GOOGLE_APPLICATION_CREDENTIALS`. No code changes
   needed — `FirestoreStorage` already implements the same interface as the
   in-memory store.
5. **Deploy**: backend + collector run fine on Render.com or any VM; frontend
   builds to static files (`npm run build`) deployable to Vercel/Netlify/anywhere.

## Org services included

Beyond core traffic monitoring, the dashboard includes:
- SSL/TLS certificate expiry checker for any hostname
- Password breach checker (k-anonymity, via Pwned Passwords — full password
  never leaves the browser/server)
- Local exposed-port scanner (flags risky services like RDP/SMB/Telnet left open)

These were chosen because they're genuinely useful at a 20-50 device org and
don't require infrastructure you don't already have.
