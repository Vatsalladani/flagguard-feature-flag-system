"""
FlagGuard SDK Sliding-Window Rate Limiter
Enforces a lightweight, thread-safe, sliding-window rate limit on public client SDK endpoints.
Default limit: 120 requests per 60 seconds per API key.
"""

import time
import threading
from typing import Dict, List
from fastapi import HTTPException, status

# Default configuration: 120 requests per 60-second window
RATE_LIMIT_MAX_REQUESTS = 120
RATE_LIMIT_WINDOW_SECONDS = 60

# Thread-safe storage: api_key -> list of timestamp floats
_lock = threading.Lock()
_request_records: Dict[str, List[float]] = {}


def check_rate_limit(
    api_key: str,
    max_requests: int = RATE_LIMIT_MAX_REQUESTS,
    window_seconds: int = RATE_LIMIT_WINDOW_SECONDS
) -> Dict[str, str]:
    """
    Evaluates sliding-window request timestamps for a given API key.
    
    If the request count within the window exceeds `max_requests`:
      Raises HTTP 429 Too Many Requests with standard Retry-After and X-RateLimit headers.
      
    If allowed:
      Records current timestamp and returns headers dictionary:
      - X-RateLimit-Limit
      - X-RateLimit-Remaining
      - X-RateLimit-Reset
    """
    now = time.time()
    cutoff = now - window_seconds

    with _lock:
        timestamps = _request_records.get(api_key, [])
        # Prune expired timestamps outside sliding window
        valid_timestamps = [t for t in timestamps if t > cutoff]

        if len(valid_timestamps) >= max_requests:
            # Calculate seconds until the oldest request exits the window
            earliest_timestamp = valid_timestamps[0]
            retry_after = max(1, int(earliest_timestamp + window_seconds - now) + 1)
            
            _request_records[api_key] = valid_timestamps
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Rate limit exceeded: Maximum {max_requests} requests per {window_seconds} seconds.",
                headers={
                    "Retry-After": str(retry_after),
                    "X-RateLimit-Limit": str(max_requests),
                    "X-RateLimit-Remaining": "0"
                }
            )

        valid_timestamps.append(now)
        _request_records[api_key] = valid_timestamps
        remaining = max_requests - len(valid_timestamps)

        # Periodic maintenance: prune keys with no recent traffic if dictionary grows large
        if len(_request_records) > 2000:
            stale_keys = [k for k, v in _request_records.items() if not v or v[-1] <= cutoff]
            for k in stale_keys:
                del _request_records[k]

    return {
        "X-RateLimit-Limit": str(max_requests),
        "X-RateLimit-Remaining": str(remaining),
        "X-RateLimit-Reset": str(int(now + window_seconds))
    }


def reset_rate_limiter():
    """Utility to clear all rate limit records (primarily for test isolation)."""
    with _lock:
        _request_records.clear()
