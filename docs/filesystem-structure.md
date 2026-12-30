# Wardline Aegis VRX Filesystem Structure

```text
app/
  main.py          startup and page registration
  models.py        database tables
  database.py      database connection
  config.py        settings
  security.py      request checks, lockouts, session expiry
  routes/          one file per area of pages
  services/        scoring, SSVC, KEV refresh, AI providers
  templates/       page layouts
  static/          styles, scripts, logos
data/              database and settings (not in Git)
docs/              manual and design notes
scripts/           database setup and demo data
tests/             automated tests (python -m pytest)
```

Backup, restore, feeds and the SSVC pages are separate files directly in app/.
