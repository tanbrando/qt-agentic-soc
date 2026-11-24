"""
Detection Rule Management & Live Logtest Sandbox API v1 Router (Synchronous).
Supports listing, authoring, toggling, deleting custom YAML rules, hot-reloading RuleEngine,
and testing draft rules in an isolated sandbox without persisting alerts.
"""

from __future__ import annotations

from typing import List

import yaml
from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import ValidationError

from server.src.api.dependencies import (
    get_rule_manager,
    require_any_operator_scope,
    require_operator_scope,
)
from server.src.common.schemas import (
    RuleSummary,
    RuleTestRequest,
    RuleTestResponse,
    RuleToggleRequest,
    RuleUpsertRequest,
)
from server.src.repositories.base import OperatorRecord
from server.src.services.rule_manager import RuleManagerService

router = APIRouter(prefix="/api/v1/rules", tags=["Rules"])


def _validation_error_detail(exc: Exception) -> str:
    if isinstance(exc, ValidationError):
        msgs = [f"{'.'.join(str(x) for x in err.get('loc', ()))}: {err.get('msg')}" for err in exc.errors()]
        return "; ".join(msgs)
    return str(exc)


@router.get("", response_model=List[RuleSummary])
def list_rules(
    _operator: OperatorRecord = Depends(require_operator_scope("read")),
    manager: RuleManagerService = Depends(get_rule_manager),
) -> List[RuleSummary]:
    """Lists all configured YAML detection rules with enabled status and raw YAML."""
    return manager.list_rules()


@router.post("/test", response_model=RuleTestResponse)
def test_rule(
    payload: RuleTestRequest,
    _operator: OperatorRecord = Depends(require_operator_scope("read")),
    manager: RuleManagerService = Depends(get_rule_manager),
) -> RuleTestResponse:
    """Evaluates a draft YAML rule in an isolated sandbox against raw log lines or recent DB events."""
    try:
        return manager.test_rule(payload)
    except (yaml.YAMLError, ValidationError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid rule YAML: {_validation_error_detail(exc)}",
        ) from exc


@router.post("/reload")
def reload_rules(
    _operator: OperatorRecord = Depends(require_any_operator_scope("rules", "investigate")),
    manager: RuleManagerService = Depends(get_rule_manager),
) -> dict:
    """Reloads all YAML detection rules from disk into the active RuleEngine."""
    count = manager.hot_reload()
    return {"status": "reloaded", "rule_count": count}


@router.get("/{rule_id}", response_model=RuleSummary)
def get_rule(
    rule_id: str,
    _operator: OperatorRecord = Depends(require_operator_scope("read")),
    manager: RuleManagerService = Depends(get_rule_manager),
) -> RuleSummary:
    """Retrieves a single detection rule by rule_id."""
    found = manager.get_rule(rule_id)
    if found is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Rule '{rule_id}' not found",
        )
    return found


@router.post("", response_model=RuleSummary, status_code=status.HTTP_201_CREATED)
def create_rule(
    payload: RuleUpsertRequest,
    _operator: OperatorRecord = Depends(require_any_operator_scope("rules", "investigate")),
    manager: RuleManagerService = Depends(get_rule_manager),
) -> RuleSummary:
    """Creates a new custom YAML detection rule and hot-reloads RuleEngine."""
    try:
        return manager.create_rule(payload.raw_yaml)
    except FileExistsError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except (yaml.YAMLError, ValidationError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid rule YAML: {_validation_error_detail(exc)}",
        ) from exc


@router.put("/{rule_id}", response_model=RuleSummary)
def update_rule(
    rule_id: str,
    payload: RuleUpsertRequest,
    _operator: OperatorRecord = Depends(require_any_operator_scope("rules", "investigate")),
    manager: RuleManagerService = Depends(get_rule_manager),
) -> RuleSummary:
    """Updates an existing detection rule YAML and hot-reloads RuleEngine."""
    try:
        return manager.update_rule(rule_id, payload.raw_yaml)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except (yaml.YAMLError, ValidationError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid rule YAML: {_validation_error_detail(exc)}",
        ) from exc


@router.patch("/{rule_id}/toggle", response_model=RuleSummary)
def toggle_rule(
    rule_id: str,
    payload: RuleToggleRequest,
    _operator: OperatorRecord = Depends(require_any_operator_scope("rules", "investigate")),
    manager: RuleManagerService = Depends(get_rule_manager),
) -> RuleSummary:
    """Enables or disables a detection rule and hot-reloads RuleEngine."""
    try:
        return manager.toggle_rule(rule_id, payload.enabled)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except (yaml.YAMLError, ValidationError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Failed to toggle rule: {_validation_error_detail(exc)}",
        ) from exc


@router.delete("/{rule_id}", status_code=status.HTTP_204_NO_CONTENT, response_class=Response)
def delete_rule(
    rule_id: str,
    _operator: OperatorRecord = Depends(require_any_operator_scope("rules", "investigate")),
    manager: RuleManagerService = Depends(get_rule_manager),
) -> Response:
    """Deletes a custom detection rule and hot-reloads RuleEngine (built-in rules are protected)."""
    try:
        manager.delete_rule(rule_id)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return Response(status_code=status.HTTP_204_NO_CONTENT)
