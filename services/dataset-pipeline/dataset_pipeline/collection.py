# Ground-truth labeling starts here, not in labeling.py: this orchestrator
# knows with certainty when each attack simulation ran (it started the
# subprocess and waited for it to finish), so the label is a fact about
# *when*, not a guess derived from the event's content. labeling.py's only
# job is matching a normalized event's timestamp against these windows.
#
# Reuses two already-built, already-safe pieces of this project rather
# than reimplementing either: agents/log-collection-engine (the real
# collector, run as a real subprocess so it observes genuinely real system
# activity) and services/attack-simulator (whose own safety guarantees —
# loopback-only, sandboxed, self-cleaning — this orchestrator inherits for
# free by shelling out to its scripts rather than duplicating their logic).

from __future__ import annotations

import json
import logging
import subprocess
import sys
import time
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from .config import DatasetPipelineConfig
from .models import CollectionWindow

logger = logging.getLogger(__name__)

# Maps each attack-simulator script's filename stem to (label, MITRE
# technique) — kept here rather than derived by string-mangling the
# filename, since the mapping is a fact about attack-simulator's contents
# this module needs to know explicitly, not something to infer.
_ATTACK_METADATA: dict[str, tuple[str, str]] = {
    "01_port_scan": ("port_scan", "T1046"),
    "02_arp_spoof_sim": ("arp_spoofing", "T1557.002"),
    "03_dns_tunneling_sim": ("dns_tunneling", "T1071.004"),
    "04_reverse_shell_sim": ("reverse_shell", "T1059"),
    "05_persistence_sim": ("persistence", "T1543.001"),
    "06_privilege_escalation_sim": ("privilege_escalation", "T1548.001"),
    "07_credential_attack_sim": ("credential_attack", "T1110"),
    "08_ransomware_behavior_sim": ("ransomware_behavior", "T1486"),
    "09_data_exfiltration_sim": ("data_exfiltration", "T1560"),
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _discover_simulations(attack_simulator_dir: Path) -> list[Path]:
    sims_dir = attack_simulator_dir / "simulations"
    return sorted(sims_dir.glob("*.sh"))


def _label_for(script_path: Path) -> tuple[str, str | None]:
    return _ATTACK_METADATA.get(script_path.stem, (script_path.stem, None))


class CollectionOrchestrator:
    def __init__(self, config: DatasetPipelineConfig) -> None:
        self._config = config
        self._collector_proc: subprocess.Popen | None = None

    def start_collector(self) -> None:
        venv_python = self._config.collection_engine_dir / ".venv" / "bin" / "python"
        python_bin = str(venv_python) if venv_python.exists() else sys.executable
        logger.info("starting log-collection-engine (%s)", python_bin)
        self._collector_proc = subprocess.Popen(
            [python_bin, "-m", "engine.main", "--config", "config/collectors.yaml"],
            cwd=str(self._config.collection_engine_dir),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(3.0)  # let every collector finish its own startup before windows start counting

    def stop_collector(self) -> None:
        if self._collector_proc is None:
            return
        logger.info("stopping log-collection-engine")
        self._collector_proc.terminate()
        try:
            self._collector_proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self._collector_proc.kill()
        self._collector_proc = None

    def run_campaign(self) -> list[CollectionWindow]:
        windows: list[CollectionWindow] = []
        self.start_collector()
        try:
            normal_start = _now_iso()
            logger.info("recording normal baseline for %.0fs", self._config.normal_window_seconds)
            time.sleep(self._config.normal_window_seconds)
            windows.append(CollectionWindow("normal", "normal", None, normal_start, _now_iso()))

            for script in _discover_simulations(self._config.attack_simulator_dir):
                label, mitre = _label_for(script)
                logger.info("running simulation: %s (label=%s)", script.name, label)
                start = _now_iso()
                subprocess.run(
                    ["bash", str(script)],
                    cwd=str(self._config.attack_simulator_dir),
                    check=False,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                windows.append(CollectionWindow(label, "attack", mitre, start, _now_iso()))
                time.sleep(1.0)  # gap between windows so boundaries don't blur
        finally:
            time.sleep(2.0)  # let the last events drain through the collector's queue
            self.stop_collector()
        return windows

    def save_windows(self, windows: list[CollectionWindow]) -> None:
        self._config.windows_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self._config.windows_path, "w") as f:
            for window in windows:
                f.write(json.dumps(asdict(window)))
                f.write("\n")
        logger.info("saved %d collection windows to %s", len(windows), self._config.windows_path)


def load_windows(path: Path) -> list[CollectionWindow]:
    windows = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                windows.append(CollectionWindow(**json.loads(line)))
    return windows
