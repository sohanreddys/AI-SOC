# Structured fields first, regex fallback second — the same layered
# approach soc-dashboard-api's data_store.py documented for its network
# graph: a detection that happens to carry an explicit `remote_ip` field
# gets a precise indicator with no guessing; a detection whose only trace
# of an IP is inside a free-text description falls back to a best-effort
# regex scan. Deliberately does NOT scan the `host` field — that's the
# monitored asset's own hostname (see Phase 4's Detection schema), not a
# remote indicator, and enriching it against threat intel APIs would be
# both wasteful and meaningless.

from __future__ import annotations

import ipaddress
import re
from typing import Any, Iterable, Mapping

from .models import Indicator, IndicatorType

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL_RE = re.compile(r"https?://[^\s\"'<>]+")
_HASH_RE = re.compile(r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b")
_DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b")

_IP_FIELDS = ("remote_ip", "dest_ip", "destination_ip", "src_ip", "source_ip")
_DOMAIN_FIELDS = ("domain", "remote_host", "remote_domain")
_URL_FIELDS = ("url", "remote_url")
_HASH_FIELDS = ("file_hash", "sha256", "sha1", "md5", "hash")

_TEXT_FIELDS = ("description", "title")


def _is_public_ip(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_multicast)


def _iter_evidence_text(payload: Mapping[str, Any]) -> Iterable[str]:
    evidence = payload.get("evidence")
    if not isinstance(evidence, list):
        return
    for item in evidence:
        if isinstance(item, str):
            yield item
        elif isinstance(item, Mapping):
            summary = item.get("summary")
            if isinstance(summary, str):
                yield summary


def extract_indicators(payload: Mapping[str, Any]) -> list[Indicator]:
    found: dict[tuple[IndicatorType, str], Indicator] = {}

    def add(indicator_type: IndicatorType, value: str) -> None:
        key = (indicator_type, value)
        if key not in found:
            found[key] = Indicator(indicator_type, value)

    for field in _IP_FIELDS:
        value = payload.get(field)
        if isinstance(value, str) and _is_public_ip(value):
            add(IndicatorType.IP, value)

    for field in _DOMAIN_FIELDS:
        value = payload.get(field)
        if isinstance(value, str) and value:
            add(IndicatorType.DOMAIN, value.lower())

    for field in _URL_FIELDS:
        value = payload.get(field)
        if isinstance(value, str) and value:
            add(IndicatorType.URL, value)

    for field in _HASH_FIELDS:
        value = payload.get(field)
        if isinstance(value, str) and _HASH_RE.fullmatch(value):
            add(IndicatorType.HASH, value.lower())

    text_blobs = [str(payload[f]) for f in _TEXT_FIELDS if isinstance(payload.get(f), str)]
    text_blobs.extend(_iter_evidence_text(payload))

    for text in text_blobs:
        url_spans: list[tuple[int, int]] = []
        for match in _URL_RE.finditer(text):
            add(IndicatorType.URL, match.group(0).rstrip(".,;)"))
            url_spans.append(match.span())
        for match in _HASH_RE.finditer(text):
            add(IndicatorType.HASH, match.group(0).lower())
        for match in _IP_RE.finditer(text):
            if _is_public_ip(match.group(0)):
                add(IndicatorType.IP, match.group(0))
        for match in _DOMAIN_RE.finditer(text):
            candidate = match.group(0)
            if _IP_RE.fullmatch(candidate):
                continue  # dotted-quad already handled as an IP, not a domain
            start, end = match.span()
            # Skip domain-shaped substrings inside an already-matched URL —
            # otherwise a URL's own path/filename (".../a.exe") gets
            # misread as a second, bogus domain indicator.
            if any(url_start <= start and end <= url_end for url_start, url_end in url_spans):
                continue
            add(IndicatorType.DOMAIN, candidate.lower())

    return list(found.values())
