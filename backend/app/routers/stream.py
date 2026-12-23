import json
import time

import redis
from fastapi import APIRouter, Depends
from fastapi.responses import StreamingResponse

from app.config import settings
from app.deps import api_error, require_permission
from app.realtime import CHANNEL, MESSAGE_TYPES, format_sse

router = APIRouter(prefix="/api/v1/stream", tags=["stream"])


def stream_events(pubsub, heartbeat_seconds: float = 15.0, poll_seconds: float = 1.0):
    last_sent = time.monotonic()
    try:
        yield ": connected\n\n"
        while True:
            raw = pubsub.get_message(ignore_subscribe_messages=True, timeout=poll_seconds)
            if raw and raw.get("type") == "message":
                try:
                    message = json.loads(raw["data"])
                except ValueError:
                    continue
                if isinstance(message, dict) and message.get("type") in MESSAGE_TYPES:
                    yield format_sse(message)
                    last_sent = time.monotonic()
                continue
            if time.monotonic() - last_sent >= heartbeat_seconds:
                yield ": keep-alive\n\n"
                last_sent = time.monotonic()
    except redis.RedisError:
        return
    finally:
        pubsub.close()


@router.get("")
def stream(user=Depends(require_permission("intel.search"))):
    try:
        client = redis.Redis.from_url(settings.redis_url, decode_responses=True, socket_connect_timeout=1)
        pubsub = client.pubsub()
        pubsub.subscribe(CHANNEL)
    except redis.RedisError:
        raise api_error(503, "stream_unavailable", "The real-time stream is unavailable")
    return StreamingResponse(
        stream_events(pubsub),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )