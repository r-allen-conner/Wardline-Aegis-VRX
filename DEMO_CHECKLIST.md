# Wardline Aegis VRX — Demo Checklist

## Setup
- [ ] Server running (uvicorn app.main:app --reload --host 0.0.0.0 --port 8000)
- [ ] Logged in as admin
- [ ] Password changed from default (Settings → Change Password)

## Core Flow
- [ ] Dashboard loads with KEV / EPSS metrics
- [ ] Add or view a CVE on /cves
- [ ] Import or view Assets on /assets
- [ ] Create a Finding on /findings and see priority + due date
- [ ] Click Assess and Write-up on a finding
- [ ] Verify a finding
- [ ] Create or view an Exception Request
- [ ] View Scorecard and Auto Scoreboard
- [ ] Open TimeScope and apply a date filter

## AI
- [ ] AI Settings configured
- [ ] AI Builder generates a document
- [ ] AI Write-up produces a risk justification

## Docs
- [ ] Enterprise manual opens from docs/
- [ ] START_GUIDE.md is current
