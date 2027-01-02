from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.routers import admin, alerts, auth, events, export, feeds, incidents, indicators, reports, stream
app = FastAPI(
    title="ThreatLens API",
    version="0.1.0",
    description="Defensive cyber threat intelligence dashboard API.",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_methods=["GET", "POST", "PATCH"],
    allow_headers=["Authorization", "Content-Type"],
)
app.include_router(auth.router)
app.include_router(admin.router)
app.include_router(feeds.router)
app.include_router(indicators.router)
app.include_router(events.router)
app.include_router(alerts.router)
app.include_router(incidents.router)
app.include_router(export.router)
app.include_router(reports.router)
app.include_router(stream.router)


@app.get("/health")
def health_check():
    return {"status": "ok", "service": "threatlens-api"}