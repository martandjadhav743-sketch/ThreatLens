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

- Phase 1: Project foundation — in progress

## Technology stack

- Python 3.14
- FastAPI
- SQLAlchemy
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

Run the initial backend test:

```powershell
pytest backend\tests\test_health.py -v
```
Start the ThreatLens API on port 8001:

```powershell
uvicorn app.main:app --reload --app-dir backend --port 8001
```

Open the health endpoint:

```text
http://127.0.0.1:8001/health
```

## Repository structure

```text
backend/
  app/
  tests/
frontend/
docker/
docs/
screenshots/
```