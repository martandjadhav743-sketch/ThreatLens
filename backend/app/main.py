from fastapi import FastAPI

app = FastAPI(
    title="ThreatLens API",
    version="0.1.0",
    description="Defensive cyber threat intelligence dashboard API.",
)


@app.get("/health")
def health_check():
    return {"status": "ok", "service": "threatlens-api"}