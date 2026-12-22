"""Token set and single-flight refresh coordination (DS-04).

Concurrent downstream requests that share one expired access token would all
present the same refresh token. Because refresh tokens are single-use with
rotation and replay detection, the losers would be treated as token thieves and
the whole family would be revoked (Q2/N3-A). This coordinator collapses the
burst into one token-endpoint call: the winner refreshes and stores the result
in a short-lived process-local cache keyed by the SHA-256 of the old refresh
token; waiters re-check the cache under the per-key lock and reuse it.

The cache key is a digest, never the token itself. The cache is process-local:
across workers, the auth server's grace window remains the fallback. See the
README "Concurrency and multiple workers" section.
"""

from __future__ import annotations

import hashlib
import threading
import time
from dataclasses import dataclass, replace
from typing import Callable

from .constants import MAX_REFRESH_CACHE_ENTRIES, MAX_REFRESH_LOCKS


@dataclass(frozen=True)
class TokenSet:
    """Access token plus the metadata needed to persist and refresh it."""

    access_token: str
    refresh_token: str | None
    expires_at: float
    scope: str = ""


RefreshFn = Callable[[str], TokenSet]


class RefreshCoordinator:
    """Collapse concurrent refreshes of the same refresh token into one call."""

    def __init__(self, cache_ttl_seconds: float = 30.0) -> None:
        self._ttl = max(float(cache_ttl_seconds), 0.0)
        self._cache: dict[str, tuple[float, TokenSet]] = {}
        self._locks: dict[str, threading.Lock] = {}
        self._guard = threading.Lock()

    @staticmethod
    def _key(refresh_token: str) -> str:
        return hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()

    def _get_lock(self, key: str) -> threading.Lock:
        with self._guard:
            lock = self._locks.get(key)
            if lock is None:
                lock = threading.Lock()
                self._locks[key] = lock
            return lock

    def _cached(self, key: str) -> TokenSet | None:
        now = time.monotonic()
        with self._guard:
            entry = self._cache.get(key)
            if entry is None:
                return None
            expires_at, tokens = entry
            if expires_at <= now:
                self._cache.pop(key, None)
                return None
            return tokens

    def _store(self, key: str, tokens: TokenSet) -> None:
        if self._ttl <= 0:
            return
        now = time.monotonic()
        with self._guard:
            for stale_key in [k for k, (exp, _) in self._cache.items() if exp <= now]:
                self._cache.pop(stale_key, None)
            if len(self._cache) >= MAX_REFRESH_CACHE_ENTRIES:
                oldest = min(self._cache, key=lambda k: self._cache[k][0])
                self._cache.pop(oldest, None)
            self._cache[key] = (now + self._ttl, tokens)

    def _prune_locks(self) -> None:
        with self._guard:
            if len(self._locks) <= MAX_REFRESH_LOCKS:
                return
            for key, lock in list(self._locks.items()):
                if key not in self._cache and not lock.locked():
                    self._locks.pop(key, None)
                if len(self._locks) <= MAX_REFRESH_LOCKS:
                    break

    def run(self, refresh_token: str, refresh_fn: RefreshFn) -> TokenSet:
        """Return a fresh token set, running ``refresh_fn`` at most once per burst."""
        if not refresh_token:
            raise ValueError("refresh token is required")
        key = self._key(refresh_token)
        cached = self._cached(key)
        if cached is not None:
            return cached

        lock = self._get_lock(key)
        with lock:
            # A concurrent request may have refreshed while we waited.
            cached = self._cached(key)
            if cached is not None:
                return cached
            tokens = refresh_fn(refresh_token)
            if tokens.refresh_token is None:
                # Provider did not rotate; keep presenting the old token next time.
                tokens = replace(tokens, refresh_token=refresh_token)
            self._store(key, tokens)
        self._prune_locks()
        return tokens

    def invalidate(self, refresh_token: str | None) -> None:
        """Drop a cached result (logout, or a refresh rejected as invalid_grant)."""
        if not refresh_token:
            return
        key = self._key(refresh_token)
        with self._guard:
            self._cache.pop(key, None)
        self._prune_locks()

    def clear(self) -> None:
        """Drop all cached results (tests / shutdown)."""
        with self._guard:
            self._cache.clear()
            for key, lock in list(self._locks.items()):
                if not lock.locked():
                    self._locks.pop(key, None)
