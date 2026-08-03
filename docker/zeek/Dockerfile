# syntax=docker/dockerfile:1
#
# Two supported deployment modes — see DEPLOYMENT.md's "Zeek" section:
#
#   1. Offline/batch: mount a directory of .pcap files at /data/pcaps and
#      this container replays them through Zeek on startup. Works
#      anywhere, no special network privileges — the safe default and
#      what docker-compose.yml wires up.
#   2. Live capture: override the command to `zeek -i eth0 local` and run
#      the container with `network_mode: host` plus `NET_ADMIN`/`NET_RAW`
#      capabilities (Linux only) to actually watch a live interface — the
#      same privilege story as agents/log-collection-engine's own
#      packet_capture collector.
#
# Either way, output lands in the same /data/zeek-logs volume
# agents/log-collection-engine's zeek_collector.py already knows how to
# tail (see collectors.linux.yaml's zeek section — flip `enabled: true`
# once this container is producing logs there).

FROM zeek/zeek:6.0.0
COPY local.zeek /usr/local/zeek/share/zeek/site/local.zeek
RUN mkdir -p /data/zeek-logs /data/pcaps
WORKDIR /data/zeek-logs

# Default: process whatever pcaps are mounted, then idle (a real capture
# session replaces this CMD — see the module docstring above).
CMD ["sh", "-c", "for f in /data/pcaps/*.pcap*; do [ -e \"$f\" ] && zeek -r \"$f\" /usr/local/zeek/share/zeek/site/local.zeek; done; tail -f /dev/null"]
