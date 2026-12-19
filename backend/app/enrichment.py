import ipaddress
import json
import re
from datetime import datetime, timezone

import redis
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.models import Enrichment, Indicator, IndicatorType

IP_PROVIDER = "local-ip-analysis"


def analyze_ip(value: str) -> dict:
    """Offline IP analysis from the address itself. No network lookups."""
    ip = ipaddress.ip_address(value.strip())
    if ip.is_loopback:
        scope = "loopback"
    elif ip.is_multicast:
        scope = "multicast"
    elif ip.is_link_local:
        scope = "link_local"
    elif ip.is_private:
        scope = "private"
    elif ip.is_reserved:
        scope = "reserved"
    elif ip.is_global:
        scope = "public"
    else:
        scope = "other"
    return {
        "provider": IP_PROVIDER,
        "version": ip.version,
        "scope": scope,
        "is_global": ip.is_global,
    }


DOMAIN_PROVIDER = "local-domain-analysis"
_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def analyze_domain(value: str) -> dict:
    """Offline domain analysis from the name itself. No DNS or network lookups."""
    domain = value.strip().lower().rstrip(".")
    labels = domain.split(".")
    if len(domain) > 253 or len(labels) < 2 or not all(_LABEL.match(label) for label in labels):
        raise ValueError(f"invalid domain: {value!r}")
    return {
        "provider": DOMAIN_PROVIDER,
        "domain": domain,
        "label_count": len(labels),
        "tld": labels[-1],
        "length": len(domain),
        "is_punycode": any(label.startswith("xn--") for label in labels),
        "digit_count": sum(ch.isdigit() for ch in domain),
    }


HASH_PROVIDER = "local-hash-analysis"
_HEX = re.compile(r"^[0-9a-f]+$")
_HASH_ALGORITHMS = {32: "md5", 40: "sha1", 64: "sha256"}
_EMPTY_INPUT_HASHES = {
    "d41d8cd98f00b204e9800998ecf8427e",
    "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
}


def analyze_hash(value: str) -> dict:
    """Offline hash analysis from the hex string itself. Never reads any file."""
    digest = value.strip().lower()
    algorithm = _HASH_ALGORITHMS.get(len(digest))
    if algorithm is None or not _HEX.match(digest):
        raise ValueError(f"invalid hash: {value!r}")
    return {
        "provider": HASH_PROVIDER,
        "hash": digest,
        "algorithm": algorithm,
        "length": len(digest),
        "is_empty_input_hash": digest in _EMPTY_INPUT_HASHES,
    }


CACHE_TTL_SECONDS = 3600
_ANALYZERS = {"ip": analyze_ip, "domain": analyze_domain, "hash": analyze_hash}


def _redis_client():
    return redis.Redis.from_url(
        settings.redis_url, decode_responses=True, socket_connect_timeout=1, socket_timeout=1
    )


def get_enrichment(kind: str, value: str, client=None) -> dict:
    """Cached offline enrichment. Falls back to direct analysis if Redis is unavailable."""
    analyzer = _ANALYZERS.get(kind)
    if analyzer is None:
        raise ValueError(f"unknown enrichment kind: {kind!r}")
    key = f"threatlens:enrich:{kind}:{value.strip().lower()}"
    cache = client if client is not None else _redis_client()
    try:
        hit = cache.get(key)
        if hit is not None:
            return {**json.loads(hit), "cached": True}
    except redis.RedisError:
        cache = None
    result = analyzer(value)
    if cache is not None:
        try:
            cache.set(key, json.dumps(result), ex=CACHE_TTL_SECONDS)
        except redis.RedisError:
            pass
    return {**result, "cached": False}


_KIND_BY_TYPE = {
    IndicatorType.ip: "ip",
    IndicatorType.domain: "domain",
    IndicatorType.hash_md5: "hash",
    IndicatorType.hash_sha1: "hash",
    IndicatorType.hash_sha256: "hash",
}


def enrich_indicator(db: Session, indicator: Indicator, client=None) -> Enrichment | None:
    """Store cached offline analysis for an indicator. Flushes but does not commit."""
    kind = _KIND_BY_TYPE.get(indicator.type)
    if kind is None:
        return None
    data = get_enrichment(kind, indicator.value, client=client)
    data.pop("cached")
    row = db.scalar(
        select(Enrichment).where(
            Enrichment.indicator_id == indicator.id, Enrichment.provider == data["provider"]
        )
    )
    now = datetime.now(timezone.utc)
    if row is None:
        row = Enrichment(indicator_id=indicator.id, provider=data["provider"], data=data, fetched_at=now)
        db.add(row)
    else:
        row.data = data
        row.fetched_at = now
    db.flush()
    return row