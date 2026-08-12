from __future__ import annotations

import time

import pytest

from app.circuit_breaker import CircuitBreaker, CircuitOpenError, CircuitState


def test_starts_closed():
    breaker = CircuitBreaker("test", failure_threshold=3, recovery_timeout=1.0)
    assert breaker.state == CircuitState.CLOSED
    breaker.before_call()  # must not raise


def test_stays_closed_below_failure_threshold():
    breaker = CircuitBreaker("test", failure_threshold=3, recovery_timeout=1.0)
    breaker.record_failure()
    breaker.record_failure()
    assert breaker.state == CircuitState.CLOSED
    breaker.before_call()  # must not raise


def test_opens_at_failure_threshold():
    breaker = CircuitBreaker("test", failure_threshold=3, recovery_timeout=1.0)
    for _ in range(3):
        breaker.record_failure()
    assert breaker.state == CircuitState.OPEN


def test_open_circuit_rejects_calls_without_touching_backend():
    breaker = CircuitBreaker("test", failure_threshold=1, recovery_timeout=10.0)
    breaker.record_failure()
    with pytest.raises(CircuitOpenError) as exc_info:
        breaker.before_call()
    assert exc_info.value.name == "test"
    assert exc_info.value.retry_after_seconds > 0


def test_success_resets_failure_count_and_closes_circuit():
    breaker = CircuitBreaker("test", failure_threshold=3, recovery_timeout=1.0)
    breaker.record_failure()
    breaker.record_failure()
    breaker.record_success()
    assert breaker.state == CircuitState.CLOSED
    # a fresh run of failures below threshold must not reopen it --
    # proves the failure counter was actually reset, not just the state
    breaker.record_failure()
    breaker.record_failure()
    assert breaker.state == CircuitState.CLOSED


def test_transitions_to_half_open_after_recovery_timeout():
    breaker = CircuitBreaker("test", failure_threshold=1, recovery_timeout=0.05)
    breaker.record_failure()
    assert breaker.state == CircuitState.OPEN
    time.sleep(0.06)
    assert breaker.state == CircuitState.HALF_OPEN
    breaker.before_call()  # half-open must allow one probe through


def test_half_open_failure_reopens_and_resets_recovery_clock():
    breaker = CircuitBreaker("test", failure_threshold=1, recovery_timeout=0.05)
    breaker.record_failure()
    time.sleep(0.06)
    assert breaker.state == CircuitState.HALF_OPEN
    breaker.before_call()
    breaker.record_failure()  # the probe failed
    assert breaker.state == CircuitState.OPEN
    with pytest.raises(CircuitOpenError):
        breaker.before_call()


def test_half_open_success_closes_circuit():
    breaker = CircuitBreaker("test", failure_threshold=1, recovery_timeout=0.05)
    breaker.record_failure()
    time.sleep(0.06)
    assert breaker.state == CircuitState.HALF_OPEN
    breaker.before_call()
    breaker.record_success()
    assert breaker.state == CircuitState.CLOSED


def test_independent_breakers_do_not_share_state():
    a = CircuitBreaker("a", failure_threshold=1, recovery_timeout=10.0)
    b = CircuitBreaker("b", failure_threshold=1, recovery_timeout=10.0)
    a.record_failure()
    assert a.state == CircuitState.OPEN
    assert b.state == CircuitState.CLOSED
