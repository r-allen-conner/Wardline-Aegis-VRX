# Wardline Aegis VRX - Progress

- Removed duplicate routes from app/main.py.
- Findings page verified.
- Next: pick a task from docs/phase1-review-checklist.md.

## Database review notes
- Role model not built (role is a text field on User).
- SQLite foreign keys are not enforced.
- Replace the placeholder secret key through .env before real use.
- Review who can delete records (Access Controls).
- Next: Authentication section of the review checklist.

## Fixes applied
- Deleting an asset or finding now unlinks related records.
- Only admins can delete records.
- Random SECRET_KEY stored in .env (not in Git).
- Role stays a text field on User; no separate Role model needed yet.

## To do
- [x] User management: admin-only page to add users, set a role (admin or analyst), reset passwords and disable accounts.
- [ ] Review what analysts may do (approve or deny exceptions, change AI settings).

- User management step 1 added at /users. Next: menu link and disabling accounts.

- Grouped dropdown menu added (app/nav.py). Next: disabling user accounts.

- Accounts can be disabled and enabled at /users. Next: review what analysts may do.

## Plan (details in docs/roadmap.md)
- [x] Fix manual finding creation: /findings POST calls calculate_priority with two arguments and uses a missing calculate_due_date.
- [x] Delete user accounts.
- [x] Users page redesign.
- [ ] SSVC (IMPORTANT).
- [x] KEV priority boost never applies (checks is_kev, which findings do not have).

- Remediation deadlines are set at /settings/sla; findings show KEV+ / KEV-. Next: delete accounts and Users page redesign.

- Shared styling for all pages: app/static/aegis-ui.css and aegis-ui.js (added by app/nav.py). Next: SSVC.

- Themes and text size: app/static/aegis-themes.js (add palettes there). The old menus were lost in commit 7ffd9d7. Next: SSVC.

- Security checks are in app/security.py. Forms and delete links need a same-origin request (tests must send an Origin header). Next: encrypted backup export.

- Encrypted export and file check: app/backup.py, /settings/backup. Next: restore, then offer a backup before factory reset.

- Restore: app/restore.py. Safety copies go to data/safety. Next: SSVC.

- SSVC stage 1 done: logic in app/services/ssvc.py, tests in tests/test_ssvc.py, calculator at /ssvc. Next: save decisions per CVE with history.

- SSVC stage 2 done: decisions saved in ssvc_decisions (add only). Next: suggest answers from KEV and CISA data.

- SSVC stage 3 done: app/services/ssvc_suggest.py. Next: stage 4 (show decisions on CVEs, Findings, Dashboard, exports), then search, filters and archive, then an AI second opinion.

- SSVC stage 4 done: app/services/ssvc_views.py. Still open: mission setting per asset, manual section. Then search, filters and archive, then an AI second opinion.

- SSVC complete: mission per asset (app/ssvc_assets.py) and docs/SSVC_Guide.md. Next: search, filters and archive.

- SSVC search, filters and archive: app/ssvc_list.py. Permanent delete not built (undecided). Next: AI second opinion.

- AI second opinion: app/ssvc_ai.py. AI settings are admin only. Testing on a free cloud model: fake data only.

- Exception approve/deny now records the signed-in user (Decided By). Next: choose analyst permissions.

- Split app/main.py: startup in main.py, pages in app/routes/, helpers in app/shared.py. Next: move page HTML into templates, analyst permissions.

- Removed unused files; added tests/test_app.py (run: python -m pytest). Next: make typed text safe on pages, analyst permissions, then templates.

- Typed text is now escaped on pages (h() in app/security.py, tests/test_safe_text.py). Next: analyst permissions.

- Admins only approve/deny, one decision each; names come from login; exports block formulas. Next: page templates.

## Later (after clean-up)
- [ ] Export feature on /ssvc (CSV and Excel).
- [ ] SSVC "Latest decision for each CVE": 5 rows per page with next/previous and page numbers; decide how it works with "Show archived".
- [ ] Explain again how "Suggest answers" gets its information (internet or not).
- [ ] Verified Closed findings: explain what happens to them; add an archive (keep the data, hide it from the table) on /findings.
- [x] Exception approver recorded as "analyst": fixed (older records keep "analyst").

- Exceptions page now uses templates (app/templates/). Next: move the other pages, a few at a time.

- Evidence, Assessments and Findings pages now use templates. Next: remaining pages, then the Later list.

- CVEs, Assets and Dashboard now use templates; fixed CVE Possible Assets and search. Next: remaining pages, then the Later list.

- All pages with the standard header now use templates. Own-layout pages (Settings, Users, AI results, SSVC) left as they are. Next: Later list.

- Findings: admins can archive and restore Verified Closed findings (nothing deleted). Next: SSVC 5-row pages.

- SSVC list shows 5 rows per page, also with Show archived. Next: SSVC export, Suggest answers explanation.

- SSVC page has CSV and Excel export of the current view. Next: permanent delete for test SSVC entries, README and manual, HTTPS.

- CVEs page has Refresh KEV (updates flags, tightens open finding deadlines). Next: permanent delete for test SSVC entries, README and manual, HTTPS.

- Admins can permanently delete archived SSVC entries. Next: README and manual, HTTPS.

- Manual 1.1 and README updated to match the app. Open: license wording (manual says proprietary, README says Apache 2.0); HTTPS before network use.

- Notices now say Copyright 2026 Reggie A. Conner, Apache 2.0 (license wording settled). Wardline Security LLC is not filed yet: after filing, transfer rights in writing and update notices.
