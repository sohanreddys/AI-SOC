"""Explicit action registry -- see `base.py`'s docstring for why this
is built by hand here rather than via decorator auto-registration."""

from __future__ import annotations

from ..models import ActionName
from .base import BaseAction
from .block_ip import BlockIPAction
from .disable_account import DisableAccountAction
from .generate_servicenow_incident import GenerateServiceNowIncidentAction
from .isolate_endpoint import IsolateEndpointAction
from .kill_process import KillProcessAction
from .notify_slack import NotifySlackAction
from .notify_teams import NotifyTeamsAction
from .open_jira_ticket import OpenJiraTicketAction
from .quarantine_file import QuarantineFileAction

ACTIONS: dict[ActionName, BaseAction] = {}


def register(name: ActionName, action: BaseAction) -> None:
    ACTIONS[name] = action


register(ActionName.BLOCK_IP, BlockIPAction())
register(ActionName.ISOLATE_ENDPOINT, IsolateEndpointAction())
register(ActionName.KILL_PROCESS, KillProcessAction())
register(ActionName.DISABLE_ACCOUNT, DisableAccountAction())
register(ActionName.QUARANTINE_FILE, QuarantineFileAction())
register(ActionName.NOTIFY_SLACK, NotifySlackAction())
register(ActionName.NOTIFY_TEAMS, NotifyTeamsAction())
register(ActionName.OPEN_JIRA_TICKET, OpenJiraTicketAction())
register(ActionName.GENERATE_SERVICENOW_INCIDENT, GenerateServiceNowIncidentAction())
