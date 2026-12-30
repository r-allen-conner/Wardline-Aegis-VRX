# Wardline Aegis VRX — Demo Checklist (1.0.0)

Use sample data only. Make a backup first (Settings → Backup).

## Setup
- [ ] Docker Desktop running; `docker compose up -d --build`
- [ ] https://localhost opens and you can sign in as admin
- [ ] Default password already changed

## Core flow
- [ ] Dashboard shows counts, SSVC totals, KEV briefing and news
- [ ] Add a CVE; click Refresh KEV
- [ ] Import or view assets
- [ ] Create a finding; check KEV+ / KEV-, deadline and SLA status
- [ ] Verify a finding; it shows Closed, or Closed Late if past its deadline
- [ ] Submit an exception and approve it as admin
- [ ] Save an SSVC decision
- [ ] Scorecard, Auto Scoreboard and TimeScope open
- [ ] Export findings; the file has a Closed Date column

## Roles and safety
- [ ] An analyst cannot delete or approve
- [ ] Create a backup and use Check backup

## Optional AI (fake data only with cloud models)
- [ ] AI settings saved; one write-up generated
