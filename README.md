# ThreatLens

ThreatLens is a defensive Cyber Threat Intelligence (CTI) dashboard project for a simulated Security Operations Centre (SOC).

It ingests threat indicators, normalises and deduplicates them, performs enrichment and severity scoring, correlates them with simulated internal security events, raises alerts, and presents role-specific dashboards.

## Security disclaimer

This project is for defensive security education and portfolio demonstration only.

It uses simulated and mock threat-intelligence data. It does not execute malware, attack systems, steal credentials, scan networks, or perform automated blocking, quarantine, termination, or modification of real systems, processes, files, or evidence.

The platform may recommend response actions and export intelligence, but it does not enforce them.

## phases

1. Project foundation
2. Database and migrations
3. Authentication and RBAC
4. Canonical IOC model
5. Feed ingestion
6. Enrichment and scoring
7. Search and IOC management
8. Internal events and correlation
9. Alerts and incidents
10. Real-time events
11. Frontend foundation
12. Role-specific dashboards
13. Visual analytics
14. Reports and exports
15. Security hardening
16. Testing and quality assurance
17. Final documentation and GitHub completion

## Current status

- Phase 1: Project foundation — complete
- Phase 2: Database and migrations — complete
- Phase 3: Authentication and RBAC — complete
- Phase 4: Canonical IOC model — complete
- Phase 5: Feed ingestion — complete
- Phase 6: Enrichment and scoring — complete
- Phase 7: Search and IOC management — complete
- Phase 8: Internal events and correlation — complete
- Phase 9: Alerts and incidents — complete
- Phase 10: Real-time events — complete
- Phase 11: Frontend foundation — complete
- Phase 12: Role-specific dashboards — complete
- Phase 13: Visual analytics — complete
- Phase 14: Reports and exports — complete

## Technology stack

- Python 3.14
- FastAPI
- SQLAlchemy 2.x
- Alembic
- PostgreSQL
- Redis
- Celery
- Pydantic
- pytest
- React
- Next.js
- TypeScript
- Tailwind CSS
- Docker Compose

## Local development

The backend virtual environment is located at `.venv`.

Activate it in PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks the script, allow scripts for the current window only, then activate again:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

Copy the environment template and keep the real `.env` out of Git:

```powershell
Copy-Item .env.example .env
```

Start PostgreSQL and Redis:

```powershell
docker compose -f docker\docker-compose.yml up -d
```

Run the backend tests:

```powershell
python -m pytest backend\tests -v
```

Start the ThreatLens API on port 8001:

```powershell
uvicorn app.main:app --reload --app-dir backend --port 8001
```

Open the health endpoint:

```text
http://127.0.0.1:8001/health
```

## Database

The schema has 22 tables defined in `backend/app/models.py`. Migrations are managed with Alembic.

Apply migrations (run from `backend/`):

```powershell
alembic upgrade head
```

Create a new migration after changing models:

```powershell
alembic revision --autogenerate -m "describe the change"
```

Check the current migration version:

```powershell
alembic current
```

## Authentication

Seed roles and permissions (from `backend/`):

```powershell
python -m app.seed
```

Create a user. The password is entered at a hidden prompt:

```powershell
python -m app.create_user
```

Log in at `POST /api/v1/auth/login` and send the returned token as `Authorization: Bearer <token>`. Interactive API docs are at `http://127.0.0.1:8001/docs`.

## Feeds and background jobs

Feed ingestion uses simulated data only. The mock feed files are in `backend/data/feeds/` and no network requests are made. Supported formats are JSON, CSV and STIX 2.1.

Indicators expire by type instead of being deleted: IP 30 days, domain 90 days, URL 90 days, email 180 days, file hashes 365 days. CVE indicators never expire. Expired indicators are marked as expired, and a feed that reports one again makes it active again.

Background jobs run with Celery and need PostgreSQL and Redis running. Use two separate PowerShell windows, with the virtual environment active in each.

Window 1, start the worker (from `backend/`):

```powershell
celery -A app.worker worker --pool=solo --loglevel=info
```

Window 2, start the scheduler (from `backend/`):

```powershell
celery -A app.worker beat --loglevel=info
```

The scheduler sends two tasks: `poll-due-feeds` every 60 seconds and `expire-indicators` every 3600 seconds. It creates a local `celerybeat-schedule` file, which is not committed.

## Enrichment and scoring


Enrichment is offline and makes no network requests. IP, domain and hash indicators get local analysis (address scope, domain labels and TLD, hash algorithm), and the results are cached in Redis for one hour. If Redis is unavailable, the analysis runs without the cache.


Severity scores (0 to 100) combine source reputation, confidence and recency. The source reputation values are assumptions for this simulated project, not measured data.


Scores are not computed during ingestion. To recompute every indicator's score and write an audit entry, run this from `backend/`:


```powershell
python -m app.rescore
```
## Internal events and correlation

Internal security events are simulated. They are stored in the `security_events` table, and no real systems are read or scanned. Correlation matches stored events against known indicators and records the matches. It does not create alerts or incidents automatically.

| Method | Route | Purpose |
|--------|-------|---------|
| POST | `/api/v1/events/ingest` | Load the mock events |
| POST | `/api/v1/events/correlate` | Match events against indicators |
| GET | `/api/v1/events` | List events with filters, pagination and matched indicator counts |
| GET | `/api/v1/events/{event_id}/matches` | Show the indicators matched to one event |
| POST | `/api/v1/events/{event_id}/link-incident` | Link a matched event to an incident (analyst action) |

Access depends on role. SOC analysts can ingest and correlate, incident responders can link events to incidents, and executives cannot list events. Linking the same event to the same incident twice does not create duplicates.

Correlation can also run as an on-demand Celery task, which is not scheduled. From `backend/`, with the worker from the previous section running, the task is defined in `app/worker.py`.

Incidents can be created with `POST /api/v1/incidents`, and a matched event can then be linked to one with this route.

## Alerts and incidents

Alerts come from simple rules that are evaluated on demand against stored indicators. Incidents are created by analysts and keep an append-only timeline. Nothing is created or changed automatically.

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/api/v1/alerts/rules` | Create an alert rule |
| GET | `/api/v1/alerts/rules` | List alert rules |
| PATCH | `/api/v1/alerts/rules/{rule_id}` | Enable or disable a rule |
| POST | `/api/v1/alerts/evaluate` | Evaluate enabled rules and create alerts |
| GET | `/api/v1/alerts` | List alerts with filters and pagination |
| PATCH | `/api/v1/alerts/{alert_id}/status` | Move an alert through its lifecycle |
| PATCH | `/api/v1/alerts/{alert_id}/assignee` | Assign or unassign an alert |
| POST | `/api/v1/incidents` | Create an incident |
| GET | `/api/v1/incidents` | List incidents |
| GET | `/api/v1/incidents/{incident_id}` | Show an incident with its timeline |
| PATCH | `/api/v1/incidents/{incident_id}/status` | Move an incident through its lifecycle |
| POST | `/api/v1/incidents/{incident_id}/timeline` | Add a manual timeline note |

## Real-time events

The API can push short notifications to connected clients as Server-Sent Events. The API publishes a message to a Redis channel each time an alert or incident is created or changed, and the stream route forwards those messages. No new tables or dependencies were needed.

| Method | Route | Purpose |
|---|---|---|
| GET | `/api/v1/stream` | Open an event stream (requires a bearer token and the `intel.search` permission) |

The stream sends four message types: `alert.created`, `alert.updated`, `incident.created` and `incident.updated`. Each message carries only the item ID, a timestamp and a small status field such as the status, severity or assignee ID. It never carries titles or indicator values, so clients fetch details through the normal read routes. The stream sends a keep-alive comment every 15 seconds. If Redis is unavailable, the stream route returns 503, and alert and incident requests still succeed without publishing.

Messages are not stored. A client that is disconnected misses what was published meanwhile, and it must reload the lists when it reconnects. All connected users receive the same messages.

## Frontend

The frontend is a Next.js (React, TypeScript, Tailwind CSS) app in `frontend/`. It talks to the API at `http://127.0.0.1:8001`, and the backend allows requests from `http://localhost:3000` and `http://127.0.0.1:3000`.

Start the backend first (see Local development), then in a second PowerShell window:

```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:3000`. Other checks, run from `frontend/`:

```powershell
npm run lint
npm run build
```

What exists:

- A login page, a signed-in layout with a role-based sidebar, a header with sign-out, and a search page for indicators.
- Signed-out visits to protected pages redirect to `/login`.
- Four role-specific dashboards are implemented: Executive, SOC Analyst, Incident Response and Threat Hunting.
- The browser does not read the real-time stream yet.

Login uses the same email validation as the API, so an address such as `analyst@threatlens.local` is rejected. `python -m app.create_user` now rejects invalid emails too. Use an address such as `analyst@example.com` for local test users.

Do not commit `frontend/node_modules`, `frontend/.next` or `frontend/.env.local`.

## Repository structure

```text
backend/
  alembic/
  app/
  data/
  tests/
frontend/
docker/
docs/
screenshots/
```