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
