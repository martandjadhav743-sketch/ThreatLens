from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Mapping, Sequence

SCORING_VERSION = "1.0"

WEIGHTS = {"confidence": 40, "reputation": 25, "recency": 20, "sightings": 15}
HALF_LIFE_DAYS = 14.0
SIGHTING_POINTS = 25
CORROBORATION_BONUS = 5
CORROBORATION_CAP = 15
DEFAULT_REPUTATION = 50

SOURCE_REPUTATION = {
    "mock-feodo-c2": 90,
    "mock-urlhaus": 85,
    "mock-malwarebazaar": 85,
    "mock-abuse-ip": 80,
    "mock-threatfox": 75,
    "mock-otx-pulses": 65,
    "mock-stix-bundle": 60,
}

BANDS = ((80, "critical"), (60, "high"), (40, "medium"), (0, "low"))


@dataclass(frozen=True)
class SourceSignal:
    feed_name: str
    confidence: int


@dataclass(frozen=True)
class ScoreResult:
    score: int
    band: str
    components: dict
    version: str = SCORING_VERSION


def _clamp(value: float, low: float = 0, high: float = 100) -> float:
    return max(low, min(high, value))


def severity_band(score: int) -> str:
    for threshold, name in BANDS:
        if score >= threshold:
            return name
    return "low"


def compute_score(
    sources: Sequence[SourceSignal],
    last_seen: datetime,
    now: datetime | None = None,
    sightings: int = 0,
    reputations: Mapping[str, int] = SOURCE_REPUTATION,
) -> ScoreResult:
    now = now or datetime.now(timezone.utc)
    if last_seen.tzinfo is None:
        last_seen = last_seen.replace(tzinfo=timezone.utc)

    confidence = _clamp(max((s.confidence for s in sources), default=0))
    reputation = _clamp(
        max((reputations.get(s.feed_name, DEFAULT_REPUTATION) for s in sources), default=0)
    )
    age_days = max(0.0, (now - last_seen).total_seconds() / 86400)
    recency = 100 * 0.5 ** (age_days / HALF_LIFE_DAYS)
    sighting_score = _clamp(max(0, sightings) * SIGHTING_POINTS)

    distinct = len({s.feed_name for s in sources})
    bonus = min(CORROBORATION_CAP, CORROBORATION_BONUS * max(0, distinct - 1))

    weighted = (
        WEIGHTS["confidence"] * confidence
        + WEIGHTS["reputation"] * reputation
        + WEIGHTS["recency"] * recency
        + WEIGHTS["sightings"] * sighting_score
    ) / 100
    score = int(round(_clamp(weighted + bonus)))

    return ScoreResult(
        score=score,
        band=severity_band(score),
        components={
            "confidence": confidence,
            "reputation": reputation,
            "recency": round(recency, 1),
            "sightings": sighting_score,
            "corroboration_bonus": bonus,
        },
    )