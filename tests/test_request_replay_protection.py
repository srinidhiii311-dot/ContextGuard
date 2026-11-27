"""Tests for Item 2: Request-level replay protection on POST /v1/action/verify.

These tests test the replay protection logic directly (without TestClient/sockets,
which hang inside the Windows AppContainer sandbox).
"""

import time
import pytest
from fastapi import HTTPException

import backend.api.gate_auth as ga


def test_valid_request_accepted():
    cache = ga.InMemoryReplayCache()
    task_id = "task-replay-1"
    nonce = "a" * 32
    now = int(time.time())
    body = b'{"task_id":"task-replay-1","action":{"action_type":"click"}}'
    sig = ga.compute_request_signature(task_id, nonce, now, body)

    # Should pass without exception
    res = ga.check_replay_protection(
        task_id=task_id,
        nonce=nonce,
        timestamp_str=str(now),
        signature=sig,
        body_bytes=body,
        cache=cache,
        clock=lambda: now,
    )
    assert res == nonce


def test_replayed_nonce_returns_409():
    cache = ga.InMemoryReplayCache()
    task_id = "task-replay-2"
    nonce = "b" * 32
    now = int(time.time())
    body = b'{"test": 1}'
    sig = ga.compute_request_signature(task_id, nonce, now, body)

    # First attempt: succeeds
    ga.check_replay_protection(
        task_id=task_id,
        nonce=nonce,
        timestamp_str=str(now),
        signature=sig,
        body_bytes=body,
        cache=cache,
        clock=lambda: now,
    )

    # Replay with identical nonce: 409 Conflict
    with pytest.raises(HTTPException) as exc_info:
        ga.check_replay_protection(
            task_id=task_id,
            nonce=nonce,
            timestamp_str=str(now),
            signature=sig,
            body_bytes=body,
            cache=cache,
            clock=lambda: now,
        )
    assert exc_info.value.status_code == 409


def test_expired_timestamp_returns_403():
    cache = ga.InMemoryReplayCache()
    task_id = "task-replay-3"
    nonce = "c" * 32
    now = 1_000_000
    stale_ts = now - 301  # default window 300
    body = b'{}'
    sig = ga.compute_request_signature(task_id, nonce, stale_ts, body)

    with pytest.raises(HTTPException) as exc_info:
        ga.check_replay_protection(
            task_id=task_id,
            nonce=nonce,
            timestamp_str=str(stale_ts),
            signature=sig,
            body_bytes=body,
            cache=cache,
            clock=lambda: now,
        )
    assert exc_info.value.status_code == 403


def test_future_timestamp_beyond_window_returns_403():
    cache = ga.InMemoryReplayCache()
    task_id = "task-replay-4"
    nonce = "d" * 32
    now = 1_000_000
    future_ts = now + 301
    body = b'{}'
    sig = ga.compute_request_signature(task_id, nonce, future_ts, body)

    with pytest.raises(HTTPException) as exc_info:
        ga.check_replay_protection(
            task_id=task_id,
            nonce=nonce,
            timestamp_str=str(future_ts),
            signature=sig,
            body_bytes=body,
            cache=cache,
            clock=lambda: now,
        )
    assert exc_info.value.status_code == 403


def test_tampered_signature_returns_403():
    cache = ga.InMemoryReplayCache()
    task_id = "task-replay-5"
    nonce = "e" * 32
    now = 1_000_000
    body = b'{}'
    sig = "0" * 64

    with pytest.raises(HTTPException) as exc_info:
        ga.check_replay_protection(
            task_id=task_id,
            nonce=nonce,
            timestamp_str=str(now),
            signature=sig,
            body_bytes=body,
            cache=cache,
            clock=lambda: now,
        )
    assert exc_info.value.status_code == 403


def test_tampered_body_returns_403():
    cache = ga.InMemoryReplayCache()
    task_id = "task-replay-6"
    nonce = "f" * 32
    now = 1_000_000
    body = b'{"legit": true}'
    tampered_body = b'{"legit": false}'
    sig = ga.compute_request_signature(task_id, nonce, now, body)

    with pytest.raises(HTTPException) as exc_info:
        ga.check_replay_protection(
            task_id=task_id,
            nonce=nonce,
            timestamp_str=str(now),
            signature=sig,
            body_bytes=tampered_body,
            cache=cache,
            clock=lambda: now,
        )
    assert exc_info.value.status_code == 403


def test_swapped_nonce_or_timestamp_returns_403():
    cache = ga.InMemoryReplayCache()
    task_id = "task-replay-7"
    nonce1 = "1" * 32
    nonce2 = "2" * 32
    now = 1_000_000
    body = b'{}'
    sig1 = ga.compute_request_signature(task_id, nonce1, now, body)

    # Signature signed for nonce1 sent with nonce2
    with pytest.raises(HTTPException) as exc_info:
        ga.check_replay_protection(
            task_id=task_id,
            nonce=nonce2,
            timestamp_str=str(now),
            signature=sig1,
            body_bytes=body,
            cache=cache,
            clock=lambda: now,
        )
    assert exc_info.value.status_code == 403


def test_missing_or_malformed_headers_returns_400():
    cache = ga.InMemoryReplayCache()
    task_id = "task-replay-8"
    now = 1_000_000
    body = b'{}'
    sig = "0" * 64

    # Nonce too short (< 16 chars)
    with pytest.raises(HTTPException) as exc_info:
        ga.check_replay_protection(
            task_id=task_id,
            nonce="short",
            timestamp_str=str(now),
            signature=sig,
            body_bytes=body,
            cache=cache,
            clock=lambda: now,
        )
    assert exc_info.value.status_code == 400

    # Nonce invalid chars
    with pytest.raises(HTTPException) as exc_info:
        ga.check_replay_protection(
            task_id=task_id,
            nonce="not-hex-or-uuid!!!@@@@$$$$****",
            timestamp_str=str(now),
            signature=sig,
            body_bytes=body,
            cache=cache,
            clock=lambda: now,
        )
    assert exc_info.value.status_code == 400

    # Timestamp not an integer
    with pytest.raises(HTTPException) as exc_info:
        ga.check_replay_protection(
            task_id=task_id,
            nonce="a" * 32,
            timestamp_str="not_an_int",
            signature=sig,
            body_bytes=body,
            cache=cache,
            clock=lambda: now,
        )
    assert exc_info.value.status_code == 400

    # Missing signature or nonce
    with pytest.raises(HTTPException) as exc_info:
        ga.check_replay_protection(
            task_id=task_id,
            nonce=None,
            timestamp_str=str(now),
            signature=sig,
            body_bytes=body,
            cache=cache,
            clock=lambda: now,
        )
    assert exc_info.value.status_code == 400


def test_forged_request_does_not_consume_nonce():
    """A forged request that fails signature must NOT poison or consume the nonce for the legit caller."""
    cache = ga.InMemoryReplayCache()
    task_id = "task-replay-9"
    nonce = "9" * 32
    now = 1_000_000
    body = b'{}'
    legit_sig = ga.compute_request_signature(task_id, nonce, now, body)
    bad_sig = "f" * 64

    # Forged request with bad signature fails with 403
    with pytest.raises(HTTPException) as exc_info:
        ga.check_replay_protection(
            task_id=task_id,
            nonce=nonce,
            timestamp_str=str(now),
            signature=bad_sig,
            body_bytes=body,
            cache=cache,
            clock=lambda: now,
        )
    assert exc_info.value.status_code == 403

    # Now the legit request with the same nonce must SUCCEED (nonce was not consumed)
    res = ga.check_replay_protection(
        task_id=task_id,
        nonce=nonce,
        timestamp_str=str(now),
        signature=legit_sig,
        body_bytes=body,
        cache=cache,
        clock=lambda: now,
    )
    assert res == nonce


def test_cache_eviction_and_expiry_with_fake_clock():
    """Verify cache TTL expiry and bounded eviction."""
    clock_time = 1_000.0
    cache = ga.InMemoryReplayCache(max_entries=3)

    # Insert entry with ttl=10
    assert cache.put_if_absent("k1", ttl=10, clock=lambda: clock_time) is True
    # Immediate duplicate rejected
    assert cache.put_if_absent("k1", ttl=10, clock=lambda: clock_time) is False

    # Advance time past TTL
    clock_time = 1_015.0
    # After TTL, putting k1 again should succeed (old expired)
    assert cache.put_if_absent("k1", ttl=10, clock=lambda: clock_time) is True

    # Test max size eviction
    cache.put_if_absent("k2", ttl=100, clock=lambda: clock_time)
    cache.put_if_absent("k3", ttl=100, clock=lambda: clock_time)
    # Cache now has k1, k2, k3 (at max_entries=3)
    cache.put_if_absent("k4", ttl=100, clock=lambda: clock_time)
    # k4 inserted, oldest unexpired or expired was pruned to stay bounded
    assert len(cache._cache) <= 3
