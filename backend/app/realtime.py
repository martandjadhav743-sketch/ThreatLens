import json
from datetime import datetime, timezone

import redis

from app.config import settings

CHANNEL = "threatlens:events"
MESSAGE_TYPES = {"alert.created", "alert.updated", "incident.created", "incident.updated"}

_client: redis.Redis | None = None


def _get_client() -> redis.Redis:
    global _client
    if _client is None:
        _client = redis.Redis.from_url(
            settings.redis_url, decode_responses=True, socket_connect_timeout=1, socket_timeout=1
        )
    return _client


def build_message(event_type: str, entity_id, **fields) -> dict:
    if event_type not in MESSAGE_TYPES:
        raise ValueError(f"Unknown message type: {event_type}")
    return {
        "type": event_type,
        "id": str(entity_id),
        "at": datetime.now(timezone.utc).isoformat(),
        **fields,
    }


def format_sse(message: dict) -> str:
    return f"event: {message['type']}\ndata: {json.dumps(message)}\n\n"


def publish(event_type: str, entity_id, **fields) -> bool:
    message = build_message(event_type, entity_id, **fields)
    try:
        _get_client().publish(CHANNEL, json.dumps(message))
    except redis.RedisError:
        return False
    return True