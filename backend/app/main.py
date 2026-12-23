from fastapi import FastAPI
from app.routers import admin, alerts, auth, events, feeds, incidents, indicators, stream
app = FastAPI(
    title="ThreatLens API",
    version="0.1.0",
    description="Defensive cyber threat intelligence dashboard API.",
)
app.include_router(auth.router)
app.include_router(admin.router)
app.include_router(feeds.router)
app.include_router(indicators.router)
app.include_router(events.router)
app.include_router(alerts.router)
app.include_router(incidents.router)
app.include_router(stream.router)

@app.get("/health")
def health_check():
    return {"status": "ok", "service": "threatlens-api"}
