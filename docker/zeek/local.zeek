##! AI-SOC's Zeek configuration — the one line that matters is the JSON
##! output switch: agents/log-collection-engine/engine/collectors/
##! zeek_collector.py explicitly parses Zeek's JSON log format
##! (`json.loads()` per line) rather than Zeek's default TSV format, whose
##! column order is declared per-file in a `#fields` header and shifts
##! across Zeek versions — see that collector's own docstring for the full
##! reasoning. Without this line, the collector will not understand
##! anything Zeek writes.

@load base/protocols/conn
@load base/protocols/dns
@load base/protocols/http
@load base/protocols/ssl

redef LogAscii::use_json = T;

# One log directory, matching zeek_collector.py's default `log_dir`
# expectation (see agents/log-collection-engine/config/collectors.linux.yaml)
# — Zeek's own log rotation (hourly by default) creates timestamped
# archives in this same directory; the collector only tails the current
# conn.log/dns.log/http.log/ssl.log symlinks.
redef Log::default_logdir = "/data/zeek-logs";
