from datetime import datetime, timedelta, timezone

import pytest

from app.feeds.catalog import MOCK_FEEDS
from app.scoring import (
    SCORING_VERSION, SOURCE_REPUTATION, WEIGHTS, SourceSignal, compute_score, severity_band,
)

NOW = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
REP = {"a": 60, "b": 60, "c": 60, "low": 40, "high": 80, "top": 100}


def run(sources, age_days, sightings=0):
    return compute_score(
        [SourceSignal(name, conf) for name, conf in sources],
        NOW - timedelta(days=age_days), now=NOW, sightings=sightings, reputations=REP,
    )


CASES = [
    ("strong-fresh", [("high", 80)], 0, 0, 72, "high"),
    ("perfect", [("top", 100)], 0, 4, 100, "critical"),
    ("aged-medium", [("a", 60)], 14, 0, 49, "medium"),
    ("corroborated", [("a", 60), ("b", 60), ("c", 60)], 14, 0, 59, "medium"),
    ("bonus-is-capped", [("top", 100), ("a", 100), ("b", 100)], 0, 4, 100, "critical"),
    ("stale-low", [("low", 40)], 56, 0, 27, "low"),
    ("no-sources", [], 0, 0, 20, "low"),
    ("confidence-clamped", [("top", 150)], 0, 0, 85, "critical"),
    ("future-last-seen", [("high", 80)], -3, 0, 72, "high"),
    ("same-source-twice", [("a", 60), ("a", 60)], 14, 0, 49, "medium"),
    ("one-sighting", [("a", 60)], 14, 1, 53, "medium"),
    ("sightings-capped", [("a", 60)], 14, 10, 64, "high"),
    ("unknown-source-default", [("unknown-feed", 64)], 14, 0, 48, "medium"),
]


@pytest.mark.parametrize("name,sources,age,sightings,score,band", CASES, ids=[c[0] for c in CASES])
def test_exact_scores(name, sources, age, sightings, score, band):
    result = run(sources, age, sightings)
    assert result.score == score
    assert result.band == band


@pytest.mark.parametrize(
    "score,band",
    [(100, "critical"), (80, "critical"), (79, "high"), (60, "high"),
     (59, "medium"), (40, "medium"), (39, "low"), (0, "low")],
)
def test_band_boundaries(score, band):
    assert severity_band(score) == band


def test_weights_sum_to_one_hundred():
    assert sum(WEIGHTS.values()) == 100


def test_every_catalog_feed_has_a_reputation():
    assert {d["name"] for d in MOCK_FEEDS} <= set(SOURCE_REPUTATION)


def test_result_explains_itself():
    result = run([("a", 60), ("b", 60)], 14)
    assert result.version == SCORING_VERSION
    assert result.components["recency"] == 50
    assert result.components["corroboration_bonus"] == 5


def test_naive_last_seen_is_treated_as_utc():
    result = compute_score(
        [SourceSignal("high", 80)], NOW.replace(tzinfo=None), now=NOW, reputations=REP,
    )
    assert result.score == 72