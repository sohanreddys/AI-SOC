"""One shared `DataStore` per process, reached via FastAPI's dependency
injection rather than a module-level global — keeps every router testable
with its own store instance (see `tests/test_api.py`) instead of all tests
fighting over one process-wide singleton.
"""

from __future__ import annotations

import httpx
from fastapi import Request

from .circuit_breaker import CircuitBreaker
from .data_store import DataStore
from .model_monitor_reader import ModelMonitorReader
from .ueba_reader import UEBAReader


def get_store(request: Request) -> DataStore:
    return request.app.state.store


def get_model_monitor_reader(request: Request) -> ModelMonitorReader:
    return request.app.state.model_monitor_reader


def get_ueba_reader(request: Request) -> UEBAReader:
    return request.app.state.ueba_reader


def get_explain_client(request: Request) -> httpx.Client:
    return request.app.state.explain_client


def get_explain_circuit_breaker(request: Request) -> CircuitBreaker:
    return request.app.state.explain_circuit_breaker


def get_soar_client(request: Request) -> httpx.Client:
    return request.app.state.soar_client
