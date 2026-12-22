import hmac
import time
from collections import defaultdict, deque

from fastapi import Header, Request

from app.core.config import settings
from app.core.errors import AppError

_hits = defaultdict(deque)


def check_access(request: Request, x_api_key: str = Header(default="")):
    if settings.api_key and not hmac.compare_digest(x_api_key, settings.api_key):
        raise AppError("unauthorized", "Missing or invalid API key.", 401)
    ip = request.client.host if request.client else "unknown"
    now, q = time.time(), _hits[ip]
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= settings.rate_limit_per_minute:
        raise AppError("rate_limited", "Too many requests. Please slow down.", 429)
    q.append(now)
