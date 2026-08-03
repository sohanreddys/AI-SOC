from __future__ import annotations

from threat_intel.models import Indicator, IndicatorType


def ip(value: str = "1.2.3.4") -> Indicator:
    return Indicator(IndicatorType.IP, value)


def domain(value: str = "evil.example.com") -> Indicator:
    return Indicator(IndicatorType.DOMAIN, value)


def url(value: str = "http://evil.example.com/a") -> Indicator:
    return Indicator(IndicatorType.URL, value)


def file_hash(value: str = "d" * 64) -> Indicator:
    return Indicator(IndicatorType.HASH, value)
