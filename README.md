# ThreatLens

ThreatLens is a defensive Cyber Threat Intelligence (CTI) dashboard project for a simulated Security Operations Centre (SOC).

It ingests threat indicators, normalises and deduplicates them, performs enrichment and severity scoring, correlates them with simulated internal security events, raises alerts, and presents role-specific dashboards.

## Security disclaimer

This project is for defensive security education and portfolio demonstration only.

It uses simulated and mock threat-intelligence data. It does not execute malware, attack systems, steal credentials, scan networks, or perform automated blocking, quarantine, termination, or modification of real systems, processes, files, or evidence.

The platform may recommend response actions and export intelligence, but it does not enforce them.

## Approved phases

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
- Phase 5: Feed ingestion — next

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

## Repository structure

```text
backend/
  alembic/
  app/
  tests/
frontend/
docker/
docs/
screenshots/
```