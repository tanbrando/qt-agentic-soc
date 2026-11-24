"""
Agent Fleet Health API v1 Router (Synchronous).
Reports endpoint collector status (online / silent / never_seen / revoked),
host metadata, active datasets, and event volume metrics.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import List

from fastapi import APIRouter, Depends

from server.src.api.dependencies import (
    get_auth_repository,
    get_log_repository,
    require_operator_scope,
)
from server.src.common.schemas import AgentHealthSummary
from server.src.repositories.base import IAuthRepository, ILogRepository, OperatorRecord

router = APIRouter(prefix="/api/v1/agents", tags=["Agents"])

ONLINE_THRESHOLD_SECONDS = 90


def _compute_agent_status(
    last_seen: datetime | None,
    revoked_at: datetime | None,
    now: datetime,
) -> str:
    if revoked_at is not None:
        return "revoked"
    if last_seen is None:
        return "never_seen"
    seen_utc = last_seen.replace(tzinfo=timezone.utc) if last_seen.tzinfo is None else last_seen.astimezone(timezone.utc)
    if (now - seen_utc).total_seconds() <= ONLINE_THRESHOLD_SECONDS:
        return "online"
    return "silent"


@router.get("", response_model=List[AgentHealthSummary])
def list_agents_fleet(
    _operator: OperatorRecord = Depends(require_operator_scope("read")),
    auth_repo: IAuthRepository = Depends(get_auth_repository),
    log_repo: ILogRepository = Depends(get_log_repository),
) -> List[AgentHealthSummary]:
    """Lists all registered agents with computed liveness status and event volume stats."""
    now = datetime.now(timezone.utc)
    since_1h = now - timedelta(hours=1)
    agents = auth_repo.list_agents()
    counts_by_agent = log_repo.get_agent_event_counts(since_1h)

    summaries: List[AgentHealthSummary] = []
    for ag in agents:
        st = counts_by_agent.get(ag.id) or {}
        summaries.append(
            AgentHealthSummary(
                id=ag.id,
                hostname=ag.hostname,
                ip_addresses=list(ag.ip_addresses or []),
                agent_version=ag.agent_version,
                status=_compute_agent_status(ag.last_seen, ag.revoked_at, now),
                created_at=ag.created_at,
                last_seen=ag.last_seen,
                revoked_at=ag.revoked_at,
                total_events=int(st.get("total_events", 0)),
                events_last_hour=int(st.get("events_last_hour", 0)),
                datasets=list(st.get("datasets") or []),
            )
        )
    return summaries
