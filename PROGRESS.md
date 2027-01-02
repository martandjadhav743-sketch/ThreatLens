# ThreatLens Progress

## Approved phase plan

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

| Phase | Status | Verification |
|---|---|---|
| 1. Project foundation | Complete | 1 test passing |
| 2. Database and migrations | Complete | 5 tests passing |
| 3. Authentication and RBAC | Complete | 27 tests passing |
| 4. Canonical IOC model | Complete | 76 tests passing |
| 5. Feed ingestion | Complete | 158 tests passing (full suite) |
| 6. Enrichment and scoring | Complete | 192 tests passing (full suite) |
| 7. Search and IOC management | Complete | 243 tests passing (full suite) |
| 8. Internal events and correlation | Complete | 275 tests passing (full suite) |
| 9. Alerts and incidents | Complete | 298 tests passing (full suite) |
| 10. Real-time events | Complete | 314 tests passing (full suite) |
| 11. Frontend foundation | Complete | 319 tests passing (full suite); frontend build and lint pass; live login and search check as soc_analyst |
| 12. Role-specific dashboards | Complete | 319 tests passing (full suite); lint and production build pass; all four dashboards verified with screenshots |
| 13. Visual analytics | Complete | 319 tests passing (full suite); lint and production build pass; all four visuals verified in the browser; screenshot saved as `phase13-visual-analytics.png` |
| 14. Reports and exports | Complete | 319 tests passing (full suite); lint and production build pass; CSV, STIX and report generation verified in the browser; screenshot saved as `phase14-exports-reporting.png` |
| 15. Security hardening | Complete | 335 tests passing (full suite); npm production audit reports 0 vulnerabilities; lint and production build pass; security headers verified in both servers |
| 16. Testing and quality assurance | Complete | 336 backend tests passing at 95.15% coverage with a 95% gate; frontend lint, typecheck and production build pass; CI workflow added |
| 17. Final documentation and GitHub completion | Complete | README handover completed; architecture, screenshots, testing, security, Docker, CI and limitations documented; clean source uploaded to GitHub |

## Phase 1 — Project foundation

### Completed

- Created project folders.
- Created Python virtual environment `.venv`.
- Activated virtual environment.
- Created initial FastAPI application.
- Created `/health` endpoint.
- Created initial pytest test.
- Installed FastAPI, Uvicorn, HTTPX, and pytest.
- Created `.gitignore`.
- Created `.env.example`.
- Created `README.md`.
- Created `PROGRESS.md`.

### Test evidence

```text
backend/tests/test_health.py::test_health_check_returns_ok PASSED
1 passed
```
## Phase 2 — Database and migrations (complete)

- Added SQLAlchemy 2.x models for 22 tables from PRD section 9 (`backend/app/models.py`).
- Added settings (`config.py`) and database session setup (`database.py`).
- Configured Alembic to read `DATABASE_URL` from the environment.
- Created and applied initial migration `1b81a584bd54`.
- Added composite index `ix_indicators_queue` (status, severity_score) and a unique constraint on (type, value).
- Added database tests. 5 tests passing.

## Phase 3 — Authentication and RBAC (complete)

- Argon2 password hashing and JWT access/refresh tokens (`security.py`). Token type is checked, so a refresh token can't be used as an access token.
- Seeded 6 roles and 10 permissions (`seed.py`); the seed is idempotent.
- Auth endpoints: `POST /api/v1/auth/login`, `POST /api/v1/auth/refresh`, `GET /api/v1/auth/me`.
- `require_permission` dependency enforces RBAC on the server. The role is read from the database on each request.
- Account lockout after 5 failed logins (15 minutes). Unknown users and wrong passwords return the same error.
- Audit log entries for login success, login failure, lockout, token refresh and access denied.
- `GET /api/v1/audit-log` is restricted to the administrator role.
- `python -m app.create_user` creates users with a hidden password prompt.
- 27 tests passing.

## Phase 4 — Canonical IOC model (complete)

- Normaliser (`normalize.py`) detects IP, domain, URL, MD5/SHA-1/SHA-256, email and CVE values.
- Canonical form: refangs defanged values (`hxxp`, `[.]`, `[@]`), lowercases hosts and hashes, compresses IPv6, strips URL fragments and default ports, uppercases CVE IDs.
- Invalid input is rejected with `InvalidIndicator`. A declared feed type must match the detected type.
- Ingest service (`ingest.py`) upserts a canonical indicator and records per-feed provenance in `indicator_sources`.
- Deduplication: the same indicator in different formats or from different feeds becomes one record.
- Aggregate confidence is the highest source confidence. `first_seen` keeps the earliest sighting and `last_seen` the latest.
- Concurrent inserts are handled using the unique (type, value) constraint.
- 76 tests passing.

## Phase 5 — Feed ingestion (complete)


- Added a feed framework in `backend/app/feeds/` (`parsers.py`, `catalog.py`, `runner.py`, `scheduler.py`) that reads JSON, CSV and STIX 2.1 bundles.
- Added seven simulated feeds in `backend/data/feeds/`. They contain mock data only and cause no network activity.
- The runner only reads files inside `backend/data/feeds`, isolates each record so one bad record cannot stop a run, and reports run statistics.
- Added a feed management API (`backend/app/routers/`) to list feeds, enable or disable them, and start a poll.
- Added Celery background jobs (`worker.py`). A scheduler polls feeds that are due, and an hourly job expires old indicators.
- Added TTL/expiry (`expiry.py`). Each indicator type has a TTL: IP 30 days, domain 90, URL 90, email 180, hashes 365. CVEs never expire.
- Each new sighting moves `expires_at` forward. An expired indicator becomes active again when a feed reports it again.
- The expiry job only changes `active` indicators to `expired`. It never deletes anything and never touches `whitelisted` or `under_review` indicators. Each run that expires indicators writes an `indicators.expired` audit entry.
- `alembic check` reports no new upgrade operations, so Phase 5 needed no new migration.

## Phase 6 — Enrichment and scoring (complete)


- Added offline enrichment (`backend/app/enrichment.py`) for IP, domain and hash indicators. It makes no network calls.
- Results are cached in Redis for 3600 seconds. If Redis is down, the analysis runs directly without the cache.
- `enrich_indicator` stores or updates one enrichment row per indicator, skips unsupported types, and flushes without committing.
- Added scoring (`backend/app/scoring.py`) that combines source reputation, confidence and recency into `severity_score`. The reputation values are assumptions, not measured data.
- Added `scoring_service.py` to recompute scores from current provenance, and `python -m app.rescore` to rescore every indicator and write an `indicators.rescored` audit entry.
- All 20 indicators in the development database have scores above 0.


### Known limits


- Scores are not computed during ingestion. Run the rescore command to refresh them.
- Enrichment is not called by ingestion and has no API route yet.


### Test evidence


```text
192 passed
```

## Phase 7 - Search and IOC management (complete)

- Added `GET /api/v1/indicators` with filters (type, status, TLP, score range), sorting and pagination.
- The `q` search parameter matches indicator values (case-insensitive) and searches notes with PostgreSQL full-text search. No separate search engine is used.
- Added `GET /api/v1/indicators/{indicator_id}` returning the indicator, its sources, enrichments, tags, notes, ATT&CK techniques and relationships.
- Added tagging and append-only notes endpoints.
- Added an ATT&CK reference catalog of 8 techniques to `seed.py`. Seeding is idempotent.
- Added `POST /api/v1/indicators/{indicator_id}/attack-techniques`. Only catalog techniques are accepted, and repeated mappings are stored once.
- Added `POST /api/v1/indicators/{indicator_id}/relationships` with the types related-to, resolves-to, communicates-with, variant-of and derived-from. Self-links are rejected.
- Added `PATCH /api/v1/indicators/{indicator_id}/status`. A reason is required. Only the status field changes and nothing is deleted.
- Every write route requires the `indicators.enrich_tag` permission and writes an audit entry.

### Known limits

- Status changes use the existing `indicators.enrich_tag` permission. A separate permission was not added.
- Enrichment still has no API route to trigger it.
- `pytest-cov` is not installed in `.venv`, so coverage has not been measured.

### Test evidence

```text
243 passed
```

## Phase 8 - Internal events and correlation (complete)

- Added mock internal security events that are stored in the existing `security_events` table. No new tables or migration were needed, and `alembic check` reported no new operations.
- Added `POST /api/v1/events/ingest` to load the mock events.
- Added `POST /api/v1/events/correlate` to match stored events against known indicators.
- Added `GET /api/v1/events` with filters and pagination. It reports the matched indicator count for each event.
- Added `GET /api/v1/events/{event_id}/matches` to list the indicators matched to one event.
- Added `POST /api/v1/events/{event_id}/link-incident` as an analyst action. Linking is idempotent, so repeating it does not create duplicates. An unknown incident returns 404 and an event with no match returns 409.
- Added an on-demand Celery correlation task in `worker.py`. It is not scheduled.
- Correlation never creates alerts or incidents automatically.

### Known limits

- The project has no incident creation route yet. Linking to a real incident was verified by an automated test only, because the development database has 0 incidents.
- Events come from mock data only. No real systems are read or scanned.

### Test evidence

```text
275 passed
```
## Phase 9 - Alerts and incidents (complete)

- No model changes were needed. The alert and incident tables already existed.
- Added alert rules with `POST /api/v1/alerts/rules`, `GET /api/v1/alerts/rules` and `PATCH /api/v1/alerts/rules/{rule_id}` to enable or disable a rule. A rule needs at least one condition, either `min_severity` (0-100) or `indicator_types`. Unknown types and out-of-range scores are rejected.
- Added `POST /api/v1/alerts/evaluate`. It checks every enabled rule against active indicators and creates alerts. It runs only on demand, with no Celery task and no schedule. An indicator that already has an unresolved alert from the same rule is skipped.
- Added `GET /api/v1/alerts` with status and minimum severity filters and pagination.
- Added `PATCH /api/v1/alerts/{alert_id}/status`. Allowed moves are new to acknowledged, acknowledged to in_progress, in_progress to resolved, and resolved to closed or back to in_progress. Other moves return 409.
- Added `PATCH /api/v1/alerts/{alert_id}/assignee` to assign or unassign an active user.
- Added `POST /api/v1/incidents`, `GET /api/v1/incidents` with a status filter, and `GET /api/v1/incidents/{incident_id}` with its timeline.
- Added `PATCH /api/v1/incidents/{incident_id}/status`. Allowed moves are open to contained and contained to closed. Other moves return 409.
- Added `POST /api/v1/incidents/{incident_id}/timeline` for manual notes. Timeline entries are append-only.
- Rule management, evaluation, alert status changes and assignment require `alerts.manage`. Creating incidents, changing their status and adding notes require `incidents.manage`. Read routes require `intel.search`.
- Every write route writes an audit entry. No response action is taken automatically.

### Known limits

- Alerts are created only when an analyst runs evaluation. Nothing runs automatically.
- Rule conditions support only a minimum severity and indicator types.
- There is no route yet to link an alert to an incident.
- Alerts are not created or closed automatically when indicators expire.

### Test evidence

```text
298 passed
```
## Phase 10 - Real-time events (complete)

- No model changes or new dependencies were needed. Redis was already in the approved stack and running in Docker Compose.
- Added `app/realtime.py` with the message format, the SSE text formatter and a `publish` function. Publishing never raises an error. It returns `False` if Redis is unavailable, so alert and incident requests are not affected.
- Added `GET /api/v1/stream`, a Server-Sent Events route. It requires a bearer token and the `intel.search` permission. It returns 401 without a login, 403 without the permission, and 503 if Redis is unavailable. It sends a keep-alive comment every 15 seconds.
- Four message types are sent: `alert.created`, `alert.updated`, `incident.created` and `incident.updated`. Messages hold only IDs, a timestamp and a status, severity or assignee ID.
- Alert evaluation publishes `alert.created` for each new alert. Alert status and assignee changes publish `alert.updated`. Incident creation publishes `incident.created`, and incident status changes publish `incident.updated`.
- A live check through the real Redis container published a demo message and read it back as correctly formatted SSE text.

### Known limits

- Messages are not stored or replayed. A client that was disconnected must reload the lists.
- All messages go through one shared channel, and every user with `intel.search` receives all of them.
- Adding a timeline note to an incident does not publish a message.
- Browser `EventSource` cannot send an `Authorization` header, so the Phase 11 frontend must read the stream with `fetch` instead.
- There is no browser client yet. The stream route was verified by automated tests and a live Redis check only.

### Test evidence

```text
314 passed
```

## Phase 11 - Frontend foundation (complete)

- Added a React, Next.js, TypeScript and Tailwind CSS app in `frontend/`. It calls the API at `http://127.0.0.1:8001`. The backend CORS settings already allowed `http://localhost:3000` and `http://127.0.0.1:3000`.
- Routes: `/`, `/login`, `/search`, and four placeholder role dashboards.
- Added a login page, a signed-in layout with a role-based sidebar, a header with sign-out, and an indicator search page.
- Signed-out visits to protected pages redirect to `/login`.
- Fixed a backend bug found during the live check: `python -m app.create_user` accepted invalid email addresses that the login route rejects. It now validates email with the same Pydantic `EmailStr` rule and rejects bad addresses before any database lookup. Added `backend/tests/test_create_user.py` with 3 cases.
- A dev user with the address `analyst@threatlens.local` exists but cannot log in, because `.local` is rejected by the email rule. It is harmless.

### Known limits

- The live check was done only as a `soc_analyst`. The executive role and the other roles are not yet verified in the browser.
- Token refresh is not verified.
- There are no automated frontend tests.
- The four dashboards were placeholders during Phase 11 and were replaced with real dashboards in Phase 12.
- The browser does not read the real-time stream yet. It must use `fetch`, not `EventSource`, because of the `Authorization` header (see Phase 10).
- There is still no route to link an alert to an incident. This was a deliberate choice.

### Test evidence

```text
319 passed, 1 warning
```

Live check as `soc_analyst`: login worked, the SOC Analyst sidebar link showed, search returned 12 of 12 and 13 of 13 results, the dashboard placeholder rendered, sign-out landed on `/login`, and a signed-out `/search?q=a` redirected to login. The frontend build and lint passed.

## Phase 12 - Role-specific dashboards (complete)


- Replaced all four placeholder dashboards with real read-only views.
- Executive Dashboard shows total, active, expired and high-severity indicator counts.
- SOC Analyst Dashboard shows total, active and high-severity counts plus the highest-severity indicators.
- Incident Response Dashboard shows open, contained and closed incident counts plus recent incidents.
- Threat Hunting Dashboard shows the top indicators by severity and the indicator-type mix in the loaded set.
- Added typed frontend helpers for indicator lists and incident lists in `frontend/src/lib/api.ts`.
- The dashboards only read data. They do not change, block, quarantine or delete anything.


### Test evidence


```text
319 passed, 1 warning
```

Frontend lint passed. The production build completed successfully. All four dashboards were checked in the browser with screenshots saved as `phase12-executive.png`, `phase12-soc-analyst.png`, `phase12-incident-response.png` and `phase12-threat-hunting.png`.

## Phase 13 - Visual analytics (complete)

- Added Recharts and Leaflet/React Leaflet dependencies.
- Added a severity distribution bar chart with five severity bands.
- Added a 14-day indicator trend line using `first_seen` dates.
- Added a top-categories donut chart using indicator types.
- Added a geographic threat-activity map with deterministic simulated placement of IP indicators.
- The map performs no real geolocation lookup and is clearly labelled as simulated.
- All four visuals were added to the Executive Dashboard.

### Test evidence

```text
319 passed, 1 warning
```

Frontend lint passed. The production build completed successfully. The full
Executive Dashboard was checked in the browser with all four visuals visible,
including the map tiles and OpenStreetMap attribution. The screenshot was saved
as `phase13-visual-analytics.png`.

## Phase 14 - Reports and exports (complete)

- Added authenticated binary download support to `frontend/src/lib/api.ts`.
- Added typed report generation support for `POST /api/v1/reports`.
- Added an Exports and reporting section to the Executive Dashboard.
- CSV and STIX downloads are available only to users with `hunts.create_export`.
- Report generation is available only to users with `reports.generate`.
- The TLP selector supports CLEAR, GREEN, AMBER and RED, and the selected TLP is sent with every export and report request.
- CSV downloads use `/api/v1/export/csv?tlp=...` and STIX downloads use `/api/v1/export/stix?tlp=...`.
- Generated reports show the report title and indicator count, and can be downloaded as JSON.
- The backend continues to enforce TLP scoping and permission checks independently of the browser controls.

### Test evidence

```text
319 passed, 1 warning
```

Frontend lint passed. The production build completed successfully.

Browser check as an administrator: the TLP selector, CSV download, STIX download, report generation and report JSON download all worked. The SOC Analyst account correctly showed no export or report controls. The screenshot was saved as `phase14-exports-reporting.png`.

### Known limits

- Report JSON is assembled in the browser from the API response; no separate server-side report file is stored.
- There is no scheduled or emailed report delivery.

## Phase 15 - Security hardening (complete)

- Added security headers to every FastAPI response: `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy` and a restrictive API Content-Security-Policy.
- Added browser security headers through `frontend/next.config.ts`, including a CSP that permits only local assets and OpenStreetMap tiles.
- Disabled the Next.js `X-Powered-By` identifying header.
- Added an `ENVIRONMENT` setting with `development`, `test` and `production` values.
- Production startup now rejects the placeholder JWT secret and any secret shorter than 32 characters.
- Added regression tests for the response headers and production JWT secret validation.
- Confirmed `.env` and `.env.*` are excluded from source control while `.env.example` remains shareable.
- Confirmed the Executive dashboard, charts and map continue to work under the new Content Security Policy.

### Test evidence

```text
335 passed
```

Production dependency audit:

```text
found 0 vulnerabilities
```

Frontend lint and production build pass. Backend and frontend security headers were verified with live HTTP responses.

### Known limits

- The frontend CSP allows `unsafe-inline` and `unsafe-eval` for Next.js compatibility; a nonce-based policy would be stronger.
- Local development uses HTTP. TLS termination and HSTS belong to the deployment environment.
- Access and refresh tokens are held in browser memory and `sessionStorage`, not secure HTTP-only cookies.
- Login protection uses per-account lockout; there is no separate per-IP rate limiter.
- The npm audit covers production JavaScript packages; Python dependencies were not independently audited with `pip-audit`.

## Phase 16 - Testing and quality assurance (complete)

- Confirmed 26 backend test modules covering authentication, indicators, feeds, correlation, scoring, enrichment, alerts, incidents, realtime events, exports, reports, scheduling and security.
- Added `pytest-cov` and `coverage` to the backend requirements for repeatable coverage measurement.
- Added `backend/pytest.ini` with automatic coverage reporting and a 95% minimum coverage gate.
- Added `tests/test_rescore.py` to exercise the command-line rescore workflow with database writes mocked.
- Suppressed only the known third-party Starlette/httpx deprecation warning from `fastapi.testclient`.
- Added a frontend `typecheck` script using `tsc --noEmit`.
- Added GitHub Actions CI to run backend tests against PostgreSQL and Redis, and frontend lint, typecheck and production build.
- Re-ran the production dependency audit with zero vulnerabilities.

### Test evidence

```text
336 passed in 37.73s
Required test coverage of 95% reached. Total coverage: 95.15%
```

Frontend checks:

```text
eslint: passed
tsc --noEmit: passed
next build: passed (8 application routes)
npm audit --omit=dev: 0 vulnerabilities
```

### Known limits

- There are no frontend component or browser end-to-end tests yet.
- Coverage is measured for the backend only.
- Untested backend areas remain in the CLI helpers: `create_user.py` (65%), `worker.py` (72%) and `seed.py` (81%).
- The GitHub Actions workflow has been created but has not run yet because the repository upload is still pending.
## Phase 17 - Final documentation and GitHub completion (complete)

- Completed the README with project overview, architecture, visual walkthrough, testing instructions, CI details, security notes, Docker service commands and known limitations.
- Corrected the phase heading and removed duplicated documentation sections.
- Recorded the final quality results: 336 backend tests passing at 95.15% coverage, clean frontend lint, typecheck and production build, and zero production npm vulnerabilities.
- Confirmed environment files remain excluded and only `.env.example` is shareable.
- Uploaded the completed project source to GitHub, excluding `.venv`, `node_modules`, `.next`, local environment files, caches and generated output.
- Added the GitHub Actions CI workflow for backend tests and frontend quality checks.

### Final project state

- Phases 1-17 complete.
- Backend: 336 tests passing with a 95% coverage gate.
- Frontend: lint, typecheck and production build passing.
- Security: headers, production-secret validation and environment-file hygiene verified.
- Documentation: README, PROGRESS and screenshots provide the full handover.
- Repository: completed source uploaded to GitHub.