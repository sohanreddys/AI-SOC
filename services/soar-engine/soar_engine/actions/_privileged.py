"""Shared helper for the three actions (`isolate_endpoint`, `block_ip`,
`disable_account`) that need real root privilege to take effect
(`pfctl`/`dscl` both refuse to mutate firewall or account state as a
normal user).

Design decision — `sudo -n` (non-interactive), never plain `sudo`: a
SOAR action that blocks on an interactive password prompt is a SOAR
action that hangs a security response indefinitely waiting on stdin
that will never arrive in an automated pipeline. `-n` makes sudo fail
immediately with a clear "a password is required" message when
passwordless privilege isn't configured, which this module turns into
an honest, structured failure (`insufficient_privilege=True`) instead
of a hang or a crash. When already running as root (`os.geteuid() ==
0`), the command runs directly with no `sudo` prefix at all -- `sudo -n`
as root would still work (a no-op passthrough) but skipping it avoids
depending on `sudo` being installed/configured at all in that case.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass


@dataclass(frozen=True)
class PrivilegedResult:
    ok: bool
    insufficient_privilege: bool
    returncode: int | None
    stdout: str
    stderr: str


def run_privileged(cmd: list[str], *, input_text: str | None = None, timeout: float = 10.0) -> PrivilegedResult:
    is_root = os.geteuid() == 0
    full_cmd = cmd if is_root else ["sudo", "-n", *cmd]
    try:
        proc = subprocess.run(
            full_cmd, input=input_text, capture_output=True, text=True, timeout=timeout,
        )
    except FileNotFoundError as exc:
        return PrivilegedResult(ok=False, insufficient_privilege=False, returncode=None, stdout="", stderr=str(exc))
    except subprocess.TimeoutExpired:
        return PrivilegedResult(ok=False, insufficient_privilege=False, returncode=None, stdout="", stderr="command timed out")

    stderr = proc.stderr or ""
    insufficient = (not is_root) and ("password is required" in stderr or "a password is required" in stderr or proc.returncode == 1 and "sudo" in stderr.lower())
    return PrivilegedResult(
        ok=proc.returncode == 0, insufficient_privilege=insufficient,
        returncode=proc.returncode, stdout=proc.stdout or "", stderr=stderr,
    )


def privilege_message(result: PrivilegedResult) -> str:
    if result.insufficient_privilege:
        return "insufficient privileges: this action needs root (or passwordless sudo) to modify firewall/account state; no changes were made"
    return f"command failed: {result.stderr.strip() or 'unknown error'}"
