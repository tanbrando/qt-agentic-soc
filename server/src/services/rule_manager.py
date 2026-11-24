"""
Dynamic Detection Rule Manager Service.
Provides CRUD, atomic YAML file persistence, thread-safe hot-reload into RuleEngine,
and an isolated Live Logtest Sandbox (against pasted raw lines or historical DB events).
"""

from __future__ import annotations

import logging
import os
import re
import secrets
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

from server.src.common.schemas import (
    ECSEvent,
    LogType,
    ParseStatus,
    RuleSummary,
    RuleTestRequest,
    RuleTestResponse,
    compute_event_id,
)
from server.src.engine.base import RuleEngine
from server.src.engine.generic_rules import build_rule_from_spec, compile_rule_predicate
from server.src.engine.loader import (
    RuleYamlSpec,
    load_rule_entries_from_dir,
    load_rule_spec_from_yaml_str,
)
from server.src.engine.recovery import reload_engine_state
from server.src.engine.state_store import ISlidingWindowStore, InMemorySlidingWindowStore
from server.src.parsers.base import ParserRegistry
from server.src.repositories.base import IAlertRepository, ILogRepository

logger = logging.getLogger(__name__)

_SAFE_RULE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    data = text.encode("utf-8")
    with open(tmp_path, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_path, path)


def _is_builtin_rule(rule_id: str, file_name: str) -> bool:
    return rule_id.startswith("asp-") or file_name.startswith("asp-")


def _spec_to_summary(path: Path, raw_yaml: str, spec: RuleYamlSpec) -> RuleSummary:
    return RuleSummary(
        id=spec.id,
        title=spec.title,
        level=spec.level,
        type=spec.detection.type,
        enabled=spec.enabled,
        is_builtin=_is_builtin_rule(spec.id, path.name),
        file_name=path.name,
        tags=list(spec.tags),
        description=spec.description,
        author=spec.author,
        cooldown=spec.cooldown,
        timespan=spec.detection.timespan,
        raw_yaml=raw_yaml,
        spec=spec.model_dump(mode="json", exclude_none=True),
    )


class RuleManagerService:
    """Thread-safe rule management, hot-reload, and dry-run logtest sandbox."""

    def __init__(
        self,
        rules_dir: Path,
        rule_engine: RuleEngine,
        window_store: ISlidingWindowStore,
        engine_lock: threading.Lock,
        log_repo: ILogRepository,
        alert_repo: IAlertRepository,
        allowed_lateness_seconds: int = 60,
        default_timezone: str = "Asia/Ho_Chi_Minh",
        future_tolerance_seconds: int = 300,
    ) -> None:
        self.rules_dir = rules_dir
        self.rule_engine = rule_engine
        self.window_store = window_store
        self.engine_lock = engine_lock
        self.log_repo = log_repo
        self.alert_repo = alert_repo
        self.allowed_lateness_seconds = allowed_lateness_seconds
        self.default_timezone = default_timezone
        self.future_tolerance_seconds = future_tolerance_seconds

    def _index_entries(self) -> Dict[str, Tuple[Path, str, RuleYamlSpec]]:
        entries = load_rule_entries_from_dir(self.rules_dir)
        return {spec.id: (path, raw_yaml, spec) for path, raw_yaml, spec in entries}

    def list_rules(self) -> List[RuleSummary]:
        entries = load_rule_entries_from_dir(self.rules_dir)
        summaries = [_spec_to_summary(path, raw, spec) for path, raw, spec in entries]
        summaries.sort(key=lambda r: (0 if r.is_builtin else 1, r.id))
        return summaries

    def get_rule(self, rule_id: str) -> Optional[RuleSummary]:
        idx = self._index_entries()
        item = idx.get(rule_id)
        if item is None:
            return None
        path, raw_yaml, spec = item
        return _spec_to_summary(path, raw_yaml, spec)

    def _validate_rule_id(self, rule_id: str) -> None:
        if not _SAFE_RULE_ID_RE.match(rule_id):
            raise ValueError(
                f"Invalid rule id {rule_id!r}. Use 2-64 lowercase letters, digits, '-' or '_'."
            )

    def hot_reload(self) -> int:
        """Reloads all YAML rules from rules_dir into RuleEngine under engine_lock."""
        specs = [spec for _p, _r, spec in load_rule_entries_from_dir(self.rules_dir)]
        with self.engine_lock:
            if hasattr(self.window_store, "clear"):
                self.window_store.clear()  # type: ignore[attr-defined]
            new_rules = [
                build_rule_from_spec(
                    spec,
                    state_store=self.window_store,
                    allowed_lateness_seconds=self.allowed_lateness_seconds,
                )
                for spec in specs
            ]
            self.rule_engine.rules = new_rules
            try:
                reload_engine_state(
                    rule_engine=self.rule_engine,
                    state_store=self.window_store,
                    log_repo=self.log_repo,
                    alert_repo=self.alert_repo,
                    allowed_lateness_seconds=self.allowed_lateness_seconds,
                )
            except Exception as exc:
                logger.warning("State warm-up after rule hot-reload skipped: %s", exc)
        active_count = sum(1 for s in specs if s.enabled)
        logger.info("Hot-reloaded %d rules (%d enabled) from %s", len(specs), active_count, self.rules_dir)
        return len(specs)

    def create_rule(self, raw_yaml: str) -> RuleSummary:
        spec = load_rule_spec_from_yaml_str(raw_yaml, source_name="<create>")
        self._validate_rule_id(spec.id)

        existing = self._index_entries()
        if spec.id in existing:
            raise FileExistsError(f"Rule with id '{spec.id}' already exists")

        dest = self.rules_dir / f"{spec.id}.yaml"
        normalized_yaml = raw_yaml if raw_yaml.endswith("\n") else raw_yaml + "\n"
        _atomic_write_text(dest, normalized_yaml)
        self.hot_reload()
        return _spec_to_summary(dest, normalized_yaml, spec)

    def update_rule(self, rule_id: str, raw_yaml: str) -> RuleSummary:
        self._validate_rule_id(rule_id)
        existing = self._index_entries()
        if rule_id not in existing:
            raise FileNotFoundError(f"Rule '{rule_id}' not found")

        spec = load_rule_spec_from_yaml_str(raw_yaml, source_name=f"{rule_id}.yaml")
        if spec.id != rule_id:
            raise ValueError(f"YAML id ({spec.id!r}) must match target rule_id ({rule_id!r})")

        target_path = existing[rule_id][0]
        normalized_yaml = raw_yaml if raw_yaml.endswith("\n") else raw_yaml + "\n"
        _atomic_write_text(target_path, normalized_yaml)
        self.hot_reload()
        return _spec_to_summary(target_path, normalized_yaml, spec)

    def toggle_rule(self, rule_id: str, enabled: bool) -> RuleSummary:
        existing = self._index_entries()
        if rule_id not in existing:
            raise FileNotFoundError(f"Rule '{rule_id}' not found")

        target_path, raw_yaml, _spec = existing[rule_id]
        data = yaml.safe_load(raw_yaml)
        if not isinstance(data, dict):
            raise ValueError(f"Invalid YAML structure in {target_path.name}")
        data["enabled"] = bool(enabled)
        dumped = yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
        validated = load_rule_spec_from_yaml_str(dumped, source_name=target_path.name)
        _atomic_write_text(target_path, dumped)
        self.hot_reload()
        return _spec_to_summary(target_path, dumped, validated)

    def delete_rule(self, rule_id: str) -> None:
        existing = self._index_entries()
        if rule_id not in existing:
            raise FileNotFoundError(f"Rule '{rule_id}' not found")

        target_path, _raw, spec = existing[rule_id]
        if _is_builtin_rule(spec.id, target_path.name):
            raise PermissionError(
                f"Cannot delete built-in rule '{rule_id}'. Disable it instead via enabled=false."
            )
        target_path.unlink(missing_ok=True)
        self.hot_reload()

    def test_rule(self, req: RuleTestRequest) -> RuleTestResponse:
        """
        Isolated dry-run sandbox: validates draft YAML, parses raw log lines (or loads recent
        DB events), and evaluates the rule in a fresh temporary window store without persisting anything.
        """
        spec = load_rule_spec_from_yaml_str(req.raw_yaml, source_name="<sandbox>")
        # Always evaluate in sandbox even if draft has enabled: false
        eval_spec = spec.model_copy(update={"enabled": True})
        temp_store = InMemorySlidingWindowStore()
        rule = build_rule_from_spec(
            eval_spec,
            state_store=temp_store,
            allowed_lateness_seconds=self.allowed_lateness_seconds,
        )

        events: List[ECSEvent] = []
        parsed_ok = 0
        unparsed = 0
        parse_errors = 0

        if req.test_against_db:
            db_events = self.log_repo.list_events(
                dataset=req.dataset or None,
                limit=req.limit,
                offset=0,
            )
            events = sorted(db_events, key=lambda e: (e.timestamp, e.event.id))
            for ev in events:
                if ev.asp.parse_status == ParseStatus.OK:
                    parsed_ok += 1
                elif ev.asp.parse_status == ParseStatus.UNPARSED:
                    unparsed += 1
                else:
                    parse_errors += 1
        else:
            log_type_val = (req.log_type or LogType.AUTH).value
            now = datetime.now(timezone.utc)
            for idx, line in enumerate(req.raw_lines):
                if not line.strip():
                    continue
                uid = compute_event_id("sandbox-agent", 0, 0, "rule-test", idx)
                meta: Dict[str, Any] = {
                    "event_uid": uid,
                    "collected_at": now,
                    "received_at": now,
                    "agent": {
                        "id": "sandbox-agent",
                        "hostname": "sandbox-host",
                        "version": "0.1.0",
                        "timezone": req.timezone,
                    },
                    "file": {
                        "path": f"<sandbox:{log_type_val}>",
                        "device": 0,
                        "inode": 0,
                        "stream_id": "rule-test",
                        "offset": idx,
                    },
                    "default_timezone": req.timezone,
                    "future_tolerance_seconds": self.future_tolerance_seconds,
                }
                ev = ParserRegistry.parse(log_type_val, line, meta)
                events.append(ev)
                if ev.asp.parse_status == ParseStatus.OK:
                    parsed_ok += 1
                elif ev.asp.parse_status == ParseStatus.UNPARSED:
                    unparsed += 1
                else:
                    parse_errors += 1
            events.sort(key=lambda e: (e.timestamp, e.event.id))

        # Count individual matching events for helpful sandbox feedback
        matched_event_count = 0
        if eval_spec.detection.type == "sequence":
            from server.src.engine.generic_rules import compile_matcher_blocks

            step_preds = [
                compile_matcher_blocks(st.selection, st.any_of, st.filter)
                for st in (eval_spec.detection.steps or [])
            ]
            for ev in events:
                if any(pred(ev) for pred in step_preds):
                    matched_event_count += 1
        else:
            pred = compile_rule_predicate(eval_spec)
            for ev in events:
                if pred(ev):
                    matched_event_count += 1

        engine = RuleEngine([rule])
        alerts = engine.evaluate_batch(events)

        return RuleTestResponse(
            valid=True,
            rule_id=spec.id,
            rule_type=spec.detection.type,
            total_events_tested=len(events),
            parsed_ok=parsed_ok,
            unparsed=unparsed,
            parse_errors=parse_errors,
            matched_event_count=matched_event_count,
            alerts=alerts,
            sample_events=[ev.to_ecs_dict() for ev in events[:25]],
        )
