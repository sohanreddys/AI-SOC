"""Zeek conn/dns/http/ssl logs -> unified schema, source="zeek".

Design decision — one normalizer class covering four Zeek log types, not
four separate classes: unlike the other seven sources, all four Zeek logs
share one `source` value ("zeek") and differ only by `event_type`
(`zeek_conn`/`zeek_dns`/`zeek_http`/`zeek_ssl`) — the registry in
`parsers/__init__.py` dispatches on `source`, so one Zeek collector needs
one Zeek normalizer. Internally it dispatches a second time on `event_type`
to four small `_describe_*`/`_mitre_*` method pairs. If Zeek log type
diversity grows significantly (Zeek ships dozens of log types), the natural
next step is promoting this to its own `zeek/` sub-package with one module
per log type — noted here as the concrete scaling path, not implemented
ahead of the need.

Design decision — endpoint fields are read defensively: Zeek's JSON writer
can emit `conn.log`'s connection-tuple fields either flat (`"id.orig_h"` as
a literal dotted key) or nested (`{"id": {"orig_h": ...}}`), depending on
Zeek version and `LogAscii` configuration. Guessing wrong would silently
produce a description full of "?" placeholders instead of real IPs, so
`_conn_tuple()` checks both shapes rather than assuming one.
"""

from __future__ import annotations

from typing import Any

from ..base import BaseNormalizer
from ..models import MitreTechnique


def _conn_tuple(data: dict[str, Any]) -> tuple[str, str, str, str]:
    nested = data.get("id")
    if isinstance(nested, dict):
        return (
            str(nested.get("orig_h", "?")),
            str(nested.get("orig_p", "?")),
            str(nested.get("resp_h", "?")),
            str(nested.get("resp_p", "?")),
        )
    return (
        str(data.get("id.orig_h", "?")),
        str(data.get("id.orig_p", "?")),
        str(data.get("id.resp_h", "?")),
        str(data.get("id.resp_p", "?")),
    )


class ZeekLogNormalizer(BaseNormalizer):
    category = "zeek"

    def extract_user(self, raw_event: dict[str, Any], data: dict[str, Any]) -> str | None:
        return None  # Zeek observes the wire, not OS-level identity.

    def extract_process(self, raw_event: dict[str, Any], data: dict[str, Any]) -> dict[str, Any] | None:
        return None

    def build_description(self, raw_event: dict[str, Any], data: dict[str, Any]) -> str:
        event_type = raw_event.get("event_type")
        handler = {
            "zeek_conn": self._describe_conn,
            "zeek_dns": self._describe_dns,
            "zeek_http": self._describe_http,
            "zeek_ssl": self._describe_ssl,
        }.get(event_type)
        return handler(data) if handler else f"Zeek event ({event_type})"

    def map_mitre(self, raw_event: dict[str, Any], data: dict[str, Any]) -> list[MitreTechnique]:
        event_type = raw_event.get("event_type")
        handler = {
            "zeek_conn": self.mitre.for_zeek_conn,
            "zeek_dns": self.mitre.for_zeek_dns,
            "zeek_http": self.mitre.for_zeek_http,
            "zeek_ssl": self.mitre.for_zeek_ssl,
        }.get(event_type)
        return handler(data) if handler else []

    @staticmethod
    def _describe_conn(data: dict[str, Any]) -> str:
        orig_h, orig_p, resp_h, resp_p = _conn_tuple(data)
        proto = data.get("proto", "?")
        service = data.get("service") or "unknown"
        duration = data.get("duration")
        return f"Zeek conn: {orig_h}:{orig_p} -> {resp_h}:{resp_p} proto={proto} service={service} duration={duration}"

    @staticmethod
    def _describe_dns(data: dict[str, Any]) -> str:
        query = data.get("query", "?")
        qtype = data.get("qtype_name") or data.get("qtype", "?")
        return f"Zeek DNS query: {query} (type {qtype})"

    @staticmethod
    def _describe_http(data: dict[str, Any]) -> str:
        method = data.get("method", "?")
        host = data.get("host", "?")
        uri = data.get("uri", "")
        status = data.get("status_code", "?")
        return f"Zeek HTTP {method} {host}{uri} -> {status}"

    @staticmethod
    def _describe_ssl(data: dict[str, Any]) -> str:
        server_name = data.get("server_name") or _conn_tuple(data)[2]
        validation = data.get("validation_status", "unknown")
        return f"Zeek SSL/TLS handshake to {server_name} (validation: {validation})"
