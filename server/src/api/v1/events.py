"""
Normalized Event Query & Telemetry Stats API v1 Router (Synchronous).
Protected by operator Bearer tokens with 'read' scope.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status

from server.src.api.dependencies import (
    get_log_repository,
    require_operator_scope,
    validate_optional_ip,
)
from server.src.common.kql import KQLParseError
from server.src.common.schemas import ECSEvent, EventStatsResponse, ParseStatus
from server.src.repositories.base import ILogRepository, OperatorRecord

router = APIRouter(prefix="/api/v1/events", tags=["Events"])


@router.get("/stats", response_model=EventStatsResponse)
def get_events_stats(
    since: Optional[datetime] = None,
    bucket_minutes: Annotated[int, Query(ge=5, le=1440)] = 60,
    _operator: OperatorRecord = Depends(require_operator_scope("read")),
    repo: ILogRepository = Depends(get_log_repository),
) -> EventStatsResponse:
    """Returns database-aggregated telemetry metrics, dataset distribution, top IPs, and histogram."""
    stats = repo.get_event_stats(since=since, bucket_minutes=bucket_minutes)
    return EventStatsResponse(**stats)


@router.get("", response_model=List[ECSEvent], response_model_by_alias=True)
def list_events(
    source_ip: Optional[str] = None,
    user_name: Optional[str] = None,
    action: Optional[str] = None,
    dataset: Optional[str] = None,
    parse_status: Optional[ParseStatus] = None,
    agent_id: Optional[str] = None,
    q: Optional[str] = None,
    since: Optional[datetime] = None,
    until: Optional[datetime] = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    _operator: OperatorRecord = Depends(require_operator_scope("read")),
    repo: ILogRepository = Depends(get_log_repository),
) -> List[ECSEvent]:
    """Lists normalized ECS events filtered by KQL-lite query (`q`), IP, user, action, dataset, agent, and time range."""
    norm_ip = validate_optional_ip(source_ip)
    try:
        return repo.list_events(
            source_ip=norm_ip,
            user_name=user_name,
            action=action,
            dataset=dataset,
            parse_status=parse_status,
            since=since,
            until=until,
            q=q,
            agent_id=agent_id,
            limit=limit,
            offset=offset,
        )
    except KQLParseError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid KQL query: {exc}",
        ) from exc
