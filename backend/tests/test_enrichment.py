import uuid

import pytest
import redis
from sqlalchemy import select

from app.database import SessionLocal
from app.enrichment import (
    CACHE_TTL_SECONDS,
    analyze_domain,
    analyze_hash,
    analyze_ip,
    enrich_indicator,
    get_enrichment,
)
from app.ingest import ingest_indicator
from app.models import Enrichment, Feed


def test_public_ipv4():
    result = analyze_ip("8.8.8.8")
    assert result["version"] == 4
    assert result["scope"] == "public"
    assert result["is_global"] is True


def test_private_ipv4():
    assert analyze_ip("192.168.1.10")["scope"] == "private"


def test_loopback_ipv4():
    assert analyze_ip("127.0.0.1")["scope"] == "loopback"


def test_link_local_ipv4():
    assert analyze_ip("169.254.1.1")["scope"] == "link_local"


def test_multicast_ipv4():
    assert analyze_ip("224.0.0.1")["scope"] == "multicast"


def test_public_ipv6():
    result = analyze_ip("2001:4860:4860::8888")
    assert result["version"] == 6
    assert result["scope"] == "public"


def test_surrounding_spaces_are_ignored():
    assert analyze_ip("  8.8.8.8 ")["scope"] == "public"


def test_invalid_ip_raises():
    with pytest.raises(ValueError):
        analyze_ip("999.1.1.1")


def test_domain_is_normalised():
    result = analyze_domain("  Example.COM. ")
    assert result["domain"] == "example.com"
    assert result["label_count"] == 2
    assert result["tld"] == "com"


def test_subdomain_label_count():
    assert analyze_domain("mail.sub.example.org")["label_count"] == 4


def test_punycode_is_flagged():
    assert analyze_domain("xn--e1afmkfd.example")["is_punycode"] is True
    assert analyze_domain("example.com")["is_punycode"] is False


def test_digit_count():
    assert analyze_domain("a1b2.example.net")["digit_count"] == 2


@pytest.mark.parametrize("bad", ["localhost", "bad_domain.com", "-bad.com", "a..com", ""])
def test_invalid_domain_raises(bad):
    with pytest.raises(ValueError):
        analyze_domain(bad)


@pytest.mark.parametrize(
    "value, algorithm",
    [("a" * 32, "md5"), ("b" * 40, "sha1"), ("c" * 64, "sha256")],
)
def test_hash_algorithm_from_length(value, algorithm):
    assert analyze_hash(value)["algorithm"] == algorithm


def test_hash_is_lowercased_and_trimmed():
    assert analyze_hash("  " + "A" * 32 + " ")["hash"] == "a" * 32


def test_empty_input_hash_is_flagged():
    empty_sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert analyze_hash(empty_sha256)["is_empty_input_hash"] is True


def test_normal_hash_is_not_flagged():
    assert analyze_hash("c" * 64)["is_empty_input_hash"] is False


@pytest.mark.parametrize("bad", ["", "xyz", "abc123", "g" * 32])
def test_invalid_hash_raises(bad):
    with pytest.raises(ValueError):
        analyze_hash(bad)


class FakeRedis:
    def __init__(self):
        self.store = {}
        self.ttls = {}

    def get(self, key):
        return self.store.get(key)

    def set(self, key, value, ex=None):
        self.store[key] = value
        self.ttls[key] = ex


class BrokenRedis:
    def get(self, key):
        raise redis.RedisError("down")

    def set(self, key, value, ex=None):
        raise redis.RedisError("down")


def test_second_lookup_is_served_from_cache():
    fake = FakeRedis()
    first = get_enrichment("ip", "8.8.8.8", client=fake)
    second = get_enrichment("ip", "8.8.8.8", client=fake)
    assert first["cached"] is False
    assert second["cached"] is True
    assert second["scope"] == first["scope"] == "public"


def test_cache_entries_expire():
    fake = FakeRedis()
    get_enrichment("hash", "a" * 32, client=fake)
    assert set(fake.ttls.values()) == {CACHE_TTL_SECONDS}


def test_cache_key_ignores_case_and_spaces():
    fake = FakeRedis()
    get_enrichment("domain", "example.com", client=fake)
    assert get_enrichment("domain", "  EXAMPLE.com ", client=fake)["cached"] is True


def test_redis_down_falls_back_to_direct_analysis():
    result = get_enrichment("domain", "example.com", client=BrokenRedis())
    assert result["cached"] is False
    assert result["domain"] == "example.com"


def test_unknown_kind_raises():
    with pytest.raises(ValueError):
        get_enrichment("url", "http://example.com", client=FakeRedis())


def test_invalid_value_is_not_cached():
    fake = FakeRedis()
    with pytest.raises(ValueError):
        get_enrichment("ip", "999.1.1.1", client=fake)
    assert fake.store == {}


@pytest.fixture
def db():
    session = SessionLocal()
    yield session
    session.rollback()
    session.close()


def make_indicator(db, value):
    feed = Feed(
        name=f"test-enrich-{uuid.uuid4().hex[:8]}", transport="mock_json",
        url="unused.json", schedule_minutes=60,
    )
    db.add(feed)
    db.flush()
    return ingest_indicator(db, value, feed.id, confidence=50).indicator


def rows_for(db, indicator):
    return db.scalars(select(Enrichment).where(Enrichment.indicator_id == indicator.id)).all()


def test_domain_indicator_is_enriched_and_stored(db):
    indicator = make_indicator(db, f"{uuid.uuid4().hex[:10]}.enrich-test.example")
    row = enrich_indicator(db, indicator, client=FakeRedis())
    assert row.provider == "local-domain-analysis"
    assert row.data["domain"] == indicator.value
    assert "cached" not in row.data


def test_ip_indicator_uses_the_ip_provider(db):
    indicator = make_indicator(db, "203.0.113.200")
    row = enrich_indicator(db, indicator, client=FakeRedis())
    assert row.provider == "local-ip-analysis"


def test_enriching_twice_keeps_one_row(db):
    indicator = make_indicator(db, uuid.uuid4().hex)
    fake = FakeRedis()
    enrich_indicator(db, indicator, client=fake)
    enrich_indicator(db, indicator, client=fake)
    rows = rows_for(db, indicator)
    assert len(rows) == 1
    assert rows[0].data["algorithm"] == "md5"


def test_url_indicator_is_skipped(db):
    indicator = make_indicator(db, f"http://{uuid.uuid4().hex[:10]}.enrich-test.example/path")
    assert enrich_indicator(db, indicator, client=FakeRedis()) is None
    assert rows_for(db, indicator) == []