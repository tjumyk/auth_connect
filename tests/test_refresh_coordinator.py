"""Unit tests for the DS-04 single-flight refresh coordinator."""

from __future__ import annotations

import threading
import time
import unittest

import _support  # noqa: F401 - ensures auth_connect is importable
from auth_connect.core.exceptions import OAuthAPIError
from auth_connect.core.refresh import RefreshCoordinator, TokenSet


def tokens(access: str, refresh: str | None = "R1", expires_in: float = 60.0) -> TokenSet:
    return TokenSet(
        access_token=access,
        refresh_token=refresh,
        expires_at=time.time() + expires_in,
        scope="openid",
    )


class RefreshCoordinatorTests(unittest.TestCase):
    def test_concurrent_burst_calls_refresh_once(self) -> None:
        coordinator = RefreshCoordinator(cache_ttl_seconds=30)
        calls = {"count": 0}
        calls_lock = threading.Lock()

        def refresh_fn(token: str) -> TokenSet:
            with calls_lock:
                calls["count"] += 1
            time.sleep(0.1)
            return tokens("A1", "R1")

        count = 8
        barrier = threading.Barrier(count)
        results: list[TokenSet] = [None] * count  # type: ignore[list-item]

        def worker(index: int) -> None:
            barrier.wait(timeout=10)
            results[index] = coordinator.run("R0", refresh_fn)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)

        self.assertEqual(calls["count"], 1)
        self.assertTrue(all(r.access_token == "A1" for r in results))
        self.assertTrue(all(r.refresh_token == "R1" for r in results))

    def test_cache_hit_avoids_second_call_within_ttl(self) -> None:
        coordinator = RefreshCoordinator(cache_ttl_seconds=30)
        calls = {"count": 0}

        def refresh_fn(token: str) -> TokenSet:
            calls["count"] += 1
            return tokens("A1", "R1")

        first = coordinator.run("R0", refresh_fn)
        second = coordinator.run("R0", refresh_fn)
        self.assertEqual(calls["count"], 1)
        self.assertEqual(first, second)
        # A different refresh token is a different key.
        coordinator.run("R-other", refresh_fn)
        self.assertEqual(calls["count"], 2)

    def test_cache_expires_after_ttl(self) -> None:
        coordinator = RefreshCoordinator(cache_ttl_seconds=0.05)
        calls = {"count": 0}

        def refresh_fn(token: str) -> TokenSet:
            calls["count"] += 1
            return tokens("A%d" % calls["count"], "R1")

        coordinator.run("R0", refresh_fn)
        self.assertEqual(calls["count"], 1)
        time.sleep(0.12)
        coordinator.run("R0", refresh_fn)
        self.assertEqual(calls["count"], 2)

    def test_zero_ttl_disables_cache_but_keeps_locking(self) -> None:
        coordinator = RefreshCoordinator(cache_ttl_seconds=0)
        calls = {"count": 0}

        def refresh_fn(token: str) -> TokenSet:
            calls["count"] += 1
            return tokens("A", "R1")

        coordinator.run("R0", refresh_fn)
        coordinator.run("R0", refresh_fn)
        self.assertEqual(calls["count"], 2)

    def test_invalidate_forces_a_new_refresh(self) -> None:
        coordinator = RefreshCoordinator(cache_ttl_seconds=30)
        calls = {"count": 0}

        def refresh_fn(token: str) -> TokenSet:
            calls["count"] += 1
            return tokens("A%d" % calls["count"], "R1")

        coordinator.run("R0", refresh_fn)
        coordinator.invalidate("R0")
        coordinator.run("R0", refresh_fn)
        self.assertEqual(calls["count"], 2)

    def test_unrotated_refresh_token_is_kept(self) -> None:
        coordinator = RefreshCoordinator(cache_ttl_seconds=30)
        calls = {"count": 0}

        def refresh_fn(token: str) -> TokenSet:
            calls["count"] += 1
            return tokens("A%d" % calls["count"], None)

        result = coordinator.run("R0", refresh_fn)
        self.assertEqual(result.refresh_token, "R0")
        again = coordinator.run("R0", refresh_fn)
        self.assertEqual(calls["count"], 1)
        self.assertEqual(again.refresh_token, "R0")

    def test_errors_are_not_cached(self) -> None:
        coordinator = RefreshCoordinator(cache_ttl_seconds=30)
        calls = {"count": 0}

        def refresh_fn(token: str) -> TokenSet:
            calls["count"] += 1
            if calls["count"] == 1:
                raise OAuthAPIError("transient")
            return tokens("A2", "R2")

        with self.assertRaises(OAuthAPIError):
            coordinator.run("R0", refresh_fn)
        result = coordinator.run("R0", refresh_fn)
        self.assertEqual(result.access_token, "A2")
        self.assertEqual(calls["count"], 2)

    def test_empty_refresh_token_rejected(self) -> None:
        coordinator = RefreshCoordinator()
        with self.assertRaises(ValueError):
            coordinator.run("", lambda token: tokens("A", "R1"))

    def test_clear_drops_all_entries(self) -> None:
        coordinator = RefreshCoordinator(cache_ttl_seconds=30)
        calls = {"count": 0}

        def refresh_fn(token: str) -> TokenSet:
            calls["count"] += 1
            return tokens("A%d" % calls["count"], "R1")

        coordinator.run("R0", refresh_fn)
        coordinator.clear()
        coordinator.run("R0", refresh_fn)
        self.assertEqual(calls["count"], 2)


if __name__ == "__main__":
    unittest.main()
