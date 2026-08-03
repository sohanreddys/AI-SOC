# Pipeline per incoming alert: suppression check -> deduplication ->
# severity-based routing. Critical/high severity bypasses grouping and goes
# straight into escalation (fast, individual delivery — you don't want a
# reverse shell notification waiting in a 30-second batch window).
# Everything else is batched by AlertGrouper and flushed on its own timer,
# trading a little latency for far fewer notifications under a burst of
# low-severity findings. Every outcome — suppressed, deduplicated, or
# delivered — is written to notifications_log_path as a JSONL audit trail,
# so "why didn't I get paged for X" always has an answer on disk.

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from .channels.base import NotificationChannel, to_payload_dict
from .config import AlertEngineConfig, SourceSpec
from .dedup import Deduplicator
from .escalation import DEFAULT_ESCALATION_POLICY, EscalationManager, EscalationPolicy
from .file_tail import FileTailer
from .grouping import AlertGrouper
from .models import SEVERITY_ORDER, Alert, AlertGroup, DeliveryResult
from .suppression import SuppressionEngine

logger = logging.getLogger(__name__)

AlertOrGroup = Alert | AlertGroup


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _meets_min_severity(severity: str, min_severity: str) -> bool:
    try:
        return SEVERITY_ORDER.index(severity) <= SEVERITY_ORDER.index(min_severity)
    except ValueError:
        return True


class AlertEngine:
    def __init__(
        self,
        config: AlertEngineConfig,
        channels: dict[str, NotificationChannel],
        escalation_policy: EscalationPolicy = DEFAULT_ESCALATION_POLICY,
    ) -> None:
        self._config = config
        self._channels = channels
        self._dedup = Deduplicator(config.dedup_window_seconds)
        self._grouper = AlertGrouper(config.grouping_window_seconds)
        self._suppression = SuppressionEngine()
        self._escalation = EscalationManager(escalation_policy, self._dispatch_escalation_step)
        self._stop = asyncio.Event()

    @property
    def suppression(self) -> SuppressionEngine:
        return self._suppression

    @property
    def grouper(self) -> AlertGrouper:
        return self._grouper

    @property
    def dedup(self) -> Deduplicator:
        return self._dedup

    def acknowledge(self, alert_id: str) -> bool:
        return self._escalation.acknowledge(alert_id)

    async def handle_raw(self, source: str, raw: dict) -> Alert:
        alert = Alert.from_raw(source, raw)
        await self.handle_alert(alert)
        return alert

    async def handle_alert(self, alert: Alert) -> None:
        if not _meets_min_severity(alert.severity, self._config.min_severity):
            return

        rule = self._suppression.is_suppressed(alert)
        if rule is not None:
            logger.info("suppressed alert on %s (%s): %s", alert.host, alert.category, rule.reason)
            await self._log_notification(alert, [DeliveryResult("suppression", True, f"suppressed by {rule.rule_id}: {rule.reason}")])
            return

        dedup_result = self._dedup.check(alert)
        if dedup_result.is_duplicate:
            logger.info("deduplicated alert on %s (%s) — occurrence #%d", alert.host, alert.category, dedup_result.occurrence_count)
            # Also written to the JSONL audit trail, not just the
            # application logger -- this module's own docstring promises
            # "every outcome... is written to notifications_log_path... so
            # 'why didn't I get paged for X' always has an answer on
            # disk," but this branch previously only logged, which meant
            # no on-disk answer existed once the log line rotated out.
            # See docs/ENTERPRISE_SECURITY_REVIEW.md §7.
            await self._log_notification(
                alert,
                [DeliveryResult("dedup", True, f"duplicate of occurrence #{dedup_result.occurrence_count}")],
            )
            return

        if alert.severity in self._config.escalated_severities:
            self._escalation.start(alert)
            return

        self._grouper.add(alert)

    async def run(self) -> None:
        # Pre-create every tailed file (touch, don't truncate) before any
        # tailer starts. Without this, a file that doesn't exist yet has a
        # race: the tailer polls for existence, and if the file is created
        # *with its first line already written* (single `open(path, "a")`
        # call, as any producer naturally does), the tailer's first open()
        # seeks to the now-nonzero end-of-file and silently skips that
        # first line. Pre-touching guarantees the tailer's first open()
        # always sees a truly empty file at offset 0.
        commands_spec = SourceSpec("commands", self._config.commands_path)
        for spec in (*self._config.sources, commands_spec):
            spec.path.parent.mkdir(parents=True, exist_ok=True)
            spec.path.touch(exist_ok=True)

        tail_tasks = [
            asyncio.create_task(self._supervised(f"tail:{spec.name}", lambda spec=spec: self._tail_source(spec)))
            for spec in self._config.sources
        ]
        flush_task = asyncio.create_task(self._supervised("flush", self._flush_loop))
        commands_task = asyncio.create_task(
            self._supervised("commands", lambda: self._tail_commands(commands_spec))
        )
        tasks = [*tail_tasks, flush_task, commands_task]
        try:
            await self._stop.wait()
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await self._escalation.shutdown()
            for group in self._grouper.pop_all():
                await self._dispatch_group(group)

    def stop(self) -> None:
        self._stop.set()

    async def _supervised(self, name: str, coro_factory) -> None:
        """Auto-restart a long-running task body on any unhandled
        exception, with a short backoff.

        Before this existed, run()'s tail/flush/commands tasks were bare
        asyncio.create_task() calls with nothing observing them — one
        unhandled exception (a transient OSError writing
        notifications.jsonl, a bug in a future channel) silently and
        permanently killed that task, with only an easy-to-miss
        "exception was never retrieved" warning at garbage-collection
        time. Depending on which task died, that meant grouped-alert
        delivery stopping forever, dedup sweeps stopping (unbounded
        growth), or one detection source silently going unread — with no
        automatic recovery. event-pipeline already has a full Supervisor
        module for exactly this; this is the same idea scoped down to
        what alert-engine's three background tasks need, rather than
        importing a second service's module wholesale. See
        docs/ENTERPRISE_SECURITY_REVIEW.md §1.
        """
        backoff = 0.5
        max_backoff = 30.0
        while not self._stop.is_set():
            try:
                await coro_factory()
                return  # clean return (e.g. stop requested mid-loop) — nothing to restart
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("alert-engine task %r crashed — restarting in %.1fs", name, backoff)
                try:
                    await asyncio.wait_for(self._stop.wait(), timeout=backoff)
                except asyncio.TimeoutError:
                    pass
                backoff = min(backoff * 2, max_backoff)

    async def _tail_source(self, spec: SourceSpec) -> None:
        async for raw in self._tail_json_lines(spec):
            await self.handle_raw(spec.name, raw)

    async def _tail_commands(self, spec: SourceSpec) -> None:
        async for command in self._tail_json_lines(spec):
            self._apply_command(command)

    def _apply_command(self, command: dict) -> None:
        action = command.get("action")
        if action == "acknowledge":
            alert_id = command.get("alert_id")
            if alert_id:
                self.acknowledge(str(alert_id))
        elif action == "suppress":
            try:
                rule = self._suppression.suppress(
                    host=command.get("host"),
                    category=command.get("category"),
                    duration_seconds=command.get("duration_seconds"),
                    reason=str(command.get("reason", "")),
                )
            except ValueError:
                # Rejected, not crashed: an out-of-policy suppress command
                # (unscoped, indefinite, or too-long) is exactly the kind
                # of malformed-or-malicious input this control channel has
                # no authentication to filter upstream — see
                # suppression.py's module docstring. Logged at WARNING,
                # not silently dropped, so an operator (or an incident
                # review) can see the attempt happened.
                logger.warning("rejected out-of-policy suppress command: %s", command, exc_info=True)
            else:
                logger.info(
                    "suppression rule %s active: host=%s category=%s reason=%r",
                    rule.rule_id,
                    rule.host,
                    rule.category,
                    rule.reason,
                )
        elif action == "unsuppress":
            rule_id = command.get("rule_id")
            if rule_id:
                self._suppression.unsuppress(str(rule_id))
        else:
            logger.warning("unknown command action: %r", action)

    async def _tail_json_lines(self, spec: SourceSpec):
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[str] = asyncio.Queue()
        # A faster poll interval than the project's bulk-log tailers (0.5s
        # default, see file_tail.py) — alerts are low-volume and latency-
        # sensitive, unlike the raw event streams those tailers follow.
        tailer = FileTailer(spec.path, poll_interval=0.2)

        def stop_check() -> bool:
            return self._stop.is_set()

        def produce() -> None:
            for line in tailer.lines(stop_check):
                loop.call_soon_threadsafe(queue.put_nowait, line)

        producer = asyncio.ensure_future(asyncio.to_thread(produce))
        try:
            while not self._stop.is_set():
                try:
                    line = await asyncio.wait_for(queue.get(), timeout=0.5)
                except asyncio.TimeoutError:
                    continue
                line = line.strip()
                if not line:
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    logger.warning("%s: skipping malformed JSON line", spec.name)
        except asyncio.CancelledError:
            raise
        finally:
            producer.cancel()
            await asyncio.gather(producer, return_exceptions=True)

    async def _flush_loop(self) -> None:
        # Ticks faster than the file tailer's poll interval so grouped
        # alerts go out promptly after their window closes rather than
        # waiting on a coarse, fixed-interval timer — latency matters more
        # for an alerting system than for the bulk log tailers elsewhere
        # in this project.
        tick_seconds = max(0.05, min(0.2, self._config.grouping_window_seconds))
        while not self._stop.is_set():
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=tick_seconds)
            except asyncio.TimeoutError:
                pass
            for group in self._grouper.pop_ready():
                await self._dispatch_group(group)
            self._dedup.sweep()

    async def _dispatch_group(self, group: AlertGroup) -> None:
        results = await self._send_to_channels(group, self._config.default_channels)
        await self._log_notification(group, results)

    async def _dispatch_escalation_step(self, alert: Alert, channels: tuple[str, ...], step_index: int) -> None:
        logger.info("escalation step %d for alert on %s -> channels=%s", step_index, alert.host, channels)
        results = await self._send_to_channels(alert, channels)
        await self._log_notification(alert, results)

    async def _send_to_channels(self, item: AlertOrGroup, channel_names: Sequence[str]) -> list[DeliveryResult]:
        results: list[DeliveryResult] = []
        for name in channel_names:
            channel = self._channels.get(name)
            if channel is None:
                results.append(DeliveryResult(name, False, "unknown channel"))
                continue
            try:
                result = await channel.send(item)
            except Exception as exc:
                logger.exception("channel %s raised while sending", name)
                result = DeliveryResult(name, False, f"unhandled error: {exc}")
            results.append(result)
        return results

    async def _log_notification(self, item: AlertOrGroup, results: list[DeliveryResult]) -> None:
        record = {
            "logged_at": _now_iso(),
            "item": to_payload_dict(item),
            "results": [asdict(r) for r in results],
        }
        await asyncio.to_thread(self._append_line, json.dumps(record))

    def _append_line(self, line: str) -> None:
        path: Path = self._config.notifications_log_path
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a") as fh:
            fh.write(line)
            fh.write("\n")
