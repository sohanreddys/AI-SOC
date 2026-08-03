"""Packet-level capture via `tshark` (Wireshark's CLI capture engine).

Design decision — `-T fields`, not `-T json` or `-T ek`: tshark's JSON/EK
output modes run the *full* protocol dissector tree and serialize all of it
— useful interactively in Wireshark, wasteful here where only a handful of
fields per packet are wanted. `-T fields -e <field> ...` tells tshark to
dissect only far enough to populate the requested fields and print them as
one delimited line per packet. On a busy interface this is a meaningfully
lower CPU-per-packet cost, which matters because packet capture is the one
collector on this list with no natural backpressure of its own — packets
arrive at wire speed whether or not this process can keep up. It is also a
much simpler parser: split on the delimiter, no JSON object pairing to get
wrong.

Design decision — reuses `stream_subprocess_lines`, same as
`unified_log.py`: tshark run with `-l` (line-buffered stdout) is exactly the
same shape of problem — a long-running child process streaming lines — so
it gets the exact same stderr-draining, clean-shutdown treatment for free.

Requires: the `tshark` binary (installed with Wireshark) and permission to
capture on a live interface. On macOS that means either running as root or,
the recommended path, installing Wireshark's "ChmodBPF" helper (bundled with
the Wireshark installer), which grants the `access_bpf` group read access to
`/dev/bpf*` so tshark can capture unprivileged. Documented in the README —
this collector fails loudly (raises, gets retried with backoff, logs why) if
neither is set up, rather than silently producing zero packets.
"""

from __future__ import annotations

from ..base_collector import BaseCollector
from ..models import EventType, Severity
from ..timestamp_utils import from_unix_epoch
from ..utils.subprocess_stream import stream_subprocess_lines

_FIELDS = [
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "_ws.col.Protocol",
    "frame.len",
]
_SEP = "\x1f"  # unit separator: won't collide with any real field value


class PacketCaptureCollector(BaseCollector):
    name = "packet_capture"
    source = "tshark"

    def run(self) -> None:
        interface = self.config.get("interface", "en0")
        bpf_filter = self.config.get("bpf_filter", "")

        cmd = ["tshark", "-i", interface, "-l", "-n", "-T", "fields", "-E", f"separator={_SEP}"]
        for field in _FIELDS:
            cmd += ["-e", field]
        if bpf_filter:
            cmd += ["-f", bpf_filter]

        for raw_line in stream_subprocess_lines(cmd, self._stop_event, self.logger):
            self._handle_line(raw_line)

    def _handle_line(self, raw_line: str) -> None:
        parts = raw_line.split(_SEP)
        if len(parts) != len(_FIELDS):
            self.logger.debug("skipping malformed tshark line (%d fields): %s", len(parts), raw_line[:120])
            return

        time_epoch, ip_src, ip_dst, tcp_src, tcp_dst, udp_src, udp_dst, protocol, frame_len = parts
        src_port = tcp_src or udp_src or None
        dst_port = tcp_dst or udp_dst or None

        self.emit(
            EventType.PACKET_SUMMARY,
            {
                "src_ip": ip_src or None,
                "dst_ip": ip_dst or None,
                "src_port": int(src_port) if src_port else None,
                "dst_port": int(dst_port) if dst_port else None,
                "protocol": protocol or None,
                "frame_len": int(frame_len) if frame_len else None,
            },
            severity=Severity.INFO,
            raw=raw_line,
            timestamp_utc=from_unix_epoch(time_epoch) if time_epoch else None,
        )
