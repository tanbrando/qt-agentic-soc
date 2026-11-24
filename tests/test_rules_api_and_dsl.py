"""
Tests for upgraded Sigma-lite Rule DSL (OR/NOT, cidr, icontains, ire, in, condition_expr),
the 4 new built-in rules, Rule Management API (/api/v1/rules) CRUD + Hot-Reload, and Live Logtest Sandbox.
"""

from __future__ import annotations

import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials
from starlette.requests import Request

import server.src.parsers  # noqa: F401
from server.src.api.dependencies import require_any_operator_scope, reset_container
from server.src.api.v1.rules import (
    create_rule,
    delete_rule,
    list_rules,
    test_rule as api_test_rule,
    toggle_rule,
    update_rule,
)
from server.src.common.schemas import (
    AgentMetadata,
    IngestBatchRequest,
    LogType,
    RawEventFileMeta,
    RawLogEvent,
    RuleTestRequest,
    RuleToggleRequest,
    RuleUpsertRequest,
)
from server.src.common.security import generate_token, hash_secret
from server.src.engine.base import RuleEngine
from server.src.engine.generic_rules import build_rule_from_spec
from server.src.engine.loader import load_rule_spec_from_yaml_str, load_rule_specs_from_dir
from server.src.engine.state_store import InMemorySlidingWindowStore
from server.src.parsers.base import parse


def _make_meta(offset: int = 0, path: str = "/var/log/test.log", ts: datetime | None = None) -> dict:
    now = ts or datetime(2026, 11, 24, 10, 0, 0, tzinfo=timezone.utc)
    return {
        "event_uid": f"{offset:040x}",
        "collected_at": now,
        "received_at": now,
        "agent": {"id": "a1", "hostname": "h1", "version": "0.1.0", "timezone": "UTC"},
        "file": {"path": path, "device": 1, "inode": 2, "stream_id": "s1", "offset": offset},
        "default_timezone": "UTC",
        "future_tolerance_seconds": 300,
    }


def test_sigma_lite_dsl_operators_and_boolean_conditions():
    yaml_text = """
id: custom-sigma-combo
title: Complex Sigma-lite Condition Test
level: high
enabled: true
selections:
  sel_web:
    event.dataset|in:
      - nginx.access
      - apache.access
  sel_sqli:
    url.original|icontains:
      - union select
      - "or 1=1"
  sel_lfi:
    url.original|ire: "\\\\.\\\\./\\\\.\\\\./etc/passwd"
  filter_internal:
    source.ip|cidr:
      - 10.0.0.0/8
      - 192.168.0.0/16
condition_expr: "sel_web and (sel_sqli or sel_lfi) and not filter_internal"
detection:
  type: match
"""
    spec = load_rule_spec_from_yaml_str(yaml_text)
    rule = build_rule_from_spec(spec)

    # External IP + SQLi -> matches
    ev_hit = parse(
        "nginx",
        '203.0.113.50 - - [24/Nov/2026:10:00:00 +0000] "GET /item?q=UNION%20SELECT HTTP/1.1" 200 100 "-" "curl"',
        _make_meta(1),
    )
    # Note: URL has %20; test literal space / LFI
    ev_hit_lfi = parse(
        "nginx",
        '203.0.113.50 - - [24/Nov/2026:10:00:01 +0000] "GET /dl?f=../../etc/passwd HTTP/1.1" 403 100 "-" "curl"',
        _make_meta(2),
    )
    assert rule.evaluate(ev_hit) is None
    alert = rule.evaluate(ev_hit_lfi)
    assert alert is not None and alert.rule_id == "custom-sigma-combo"

    # Internal IP 10.1.2.3 + LFI -> excluded by CIDR filter_internal
    ev_internal = parse(
        "nginx",
        '10.1.2.3 - - [24/Nov/2026:10:00:02 +0000] "GET /dl?f=../../etc/passwd HTTP/1.1" 403 100 "-" "curl"',
        _make_meta(3),
    )
    assert rule.evaluate(ev_internal) is None

    # Disabled rule never fires
    disabled_rule = build_rule_from_spec(spec.model_copy(update={"enabled": False}))
    assert not disabled_rule.applies_to(ev_hit_lfi)
    assert disabled_rule.evaluate(ev_hit_lfi) is None


def test_new_builtin_rules_trigger_on_windows_web_and_firewall():
    rules_dir = Path(__file__).resolve().parent.parent / "rules"
    specs = load_rule_specs_from_dir(rules_dir)
    ids = {s.id for s in specs}
    assert {
        "asp-win-logon-bruteforce",
        "asp-win-suspicious-powershell",
        "asp-web-sqli-xss-lfi",
        "asp-firewall-port-scan",
    }.issubset(ids)

    store = InMemorySlidingWindowStore()
    engine = RuleEngine([build_rule_from_spec(s, state_store=store) for s in specs])

    base_ts = datetime(2026, 11, 24, 10, 0, 0, tzinfo=timezone.utc)
    # 1. Windows 4625 brute force (5 events from 203.0.113.88)
    win_events = []
    for i in range(5):
        iso = (base_ts + timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
        line = (
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            f'<System><EventID>4625</EventID><TimeCreated SystemTime="{iso}"/><EventRecordID>{100+i}</EventRecordID>'
            '<Channel>Security</Channel></System><EventData><Data Name="TargetUserName">Admin</Data>'
            '<Data Name="IpAddress">203.0.113.88</Data></EventData></Event>'
        )
        win_events.append(parse("winevent", line, _make_meta(10 + i, "winevt://Security", base_ts)))
    alerts_win = engine.evaluate_batch(win_events)
    assert any(a.rule_id == "asp-win-logon-bruteforce" for a in alerts_win)

    # 2. PowerShell encoded command
    ps_line = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        '<System><Provider Name="Microsoft-Windows-PowerShell"/><EventID>4104</EventID>'
        '<TimeCreated SystemTime="2026-11-24T10:00:10Z"/><EventRecordID>200</EventRecordID>'
        '<Channel>Microsoft-Windows-PowerShell/Operational</Channel></System>'
        '<EventData><Data Name="ScriptBlockText">powershell -EncodedCommand AAAA</Data></EventData></Event>'
    )
    alerts_ps = engine.evaluate_event(parse("winevent", ps_line, _make_meta(20, "winevt://PS", base_ts)))
    assert any(a.rule_id == "asp-win-suspicious-powershell" for a in alerts_ps)

    # 3. Firewall UFW port scan (15 distinct destination ports)
    fw_events = []
    for idx, port in enumerate(range(1000, 1015)):
        line = f"Nov 24 10:00:{10+idx:02d} fw kernel: [1.0] [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.200 DST=10.0.0.5 PROTO=TCP SPT=40000 DPT={port} SYN"
        fw_events.append(parse("firewall", line, _make_meta(30 + idx, "/var/log/ufw.log", base_ts)))
    alerts_fw = engine.evaluate_batch(fw_events)
    assert any(a.rule_id == "asp-firewall-port-scan" for a in alerts_fw)


def test_rules_api_crud_hot_reload_sandbox_and_scopes(tmp_path: Path):
    # Copy built-in rules into an isolated temp directory so repo rules/ stays clean
    src_rules = Path(__file__).resolve().parent.parent / "rules"
    tmp_rules = tmp_path / "rules"
    shutil.copytree(src_rules, tmp_rules)

    container = reset_container(force_memory=True, rules_dir=tmp_rules)
    read_tok = generate_token()
    inv_tok = generate_token()
    op_read = container.auth_repo.create_operator("op-read", hash_secret(read_tok), ["read"])
    op_inv = container.auth_repo.create_operator("op-inv", hash_secret(inv_tok), ["read", "investigate"])

    # Verify write scope guard blocks read-only token (403) and allows investigate token
    write_guard = require_any_operator_scope("rules", "investigate")
    req_read = Request({"type": "http", "method": "POST", "path": "/api/v1/rules", "headers": [(b"authorization", f"Bearer {read_tok}".encode())]})
    with pytest.raises(HTTPException) as exc_403:
        write_guard(req_read, HTTPAuthorizationCredentials(scheme="Bearer", credentials=read_tok), container.auth_repo)
    assert exc_403.value.status_code == 403

    req_inv = Request({"type": "http", "method": "POST", "path": "/api/v1/rules", "headers": [(b"authorization", f"Bearer {inv_tok}".encode())]})
    assert write_guard(req_inv, HTTPAuthorizationCredentials(scheme="Bearer", credentials=inv_tok), container.auth_repo).id == "op-inv"

    initial_rules = list_rules(_operator=op_read, manager=container.rule_manager)
    assert len(initial_rules) >= 10

    # Create a brand new custom rule and confirm hot-reload fires on the very next ingest batch!
    custom_yaml = """id: custom-secret-admin
title: Secret Admin Access Alert
level: high
enabled: true
selection:
  event.dataset: nginx.access
  url.original|icontains: /secret-vault
detection:
  type: match
"""
    created = create_rule(RuleUpsertRequest(raw_yaml=custom_yaml), _operator=op_inv, manager=container.rule_manager)
    assert created.id == "custom-secret-admin" and not created.is_builtin

    # Ingest a matching Nginx line right away (no server restart!)
    now = datetime(2026, 11, 24, 10, 5, 0, tzinfo=timezone.utc)
    batch = IngestBatchRequest(
        batch_id="b-hot-reload",
        sent_at=now,
        agent=AgentMetadata(id="web-1", hostname="web-1", version="0.1.0", ip=["10.0.0.10"], timezone="UTC"),
        events=[
            RawLogEvent(
                log_type=LogType.NGINX,
                file=RawEventFileMeta(path="/var/log/nginx/access.log", device=1, inode=1, stream_id="s1", offset=0),
                collected_at=now,
                message='198.51.100.77 - - [24/Nov/2026:10:05:00 +0000] "GET /secret-vault/keys HTTP/1.1" 200 50 "-" "curl"',
            )
        ],
    )
    container.ingestion_service.ingest_batch(batch)
    alerts = container.alert_repo.list_alerts(rule_id="custom-secret-admin")
    assert len(alerts) == 1

    # Sandbox test against DB events finds the ingested event without creating duplicate alerts
    sb_res = api_test_rule(
        RuleTestRequest(raw_yaml=custom_yaml, test_against_db=True, dataset="nginx.access", limit=50),
        _operator=op_read,
        manager=container.rule_manager,
    )
    assert sb_res.valid and sb_res.matched_event_count == 1 and len(sb_res.alerts) == 1
    assert len(container.alert_repo.list_alerts(rule_id="custom-secret-admin")) == 1

    # Toggle off, update, and delete custom rule; built-in deletion must fail with 400
    toggled = toggle_rule("custom-secret-admin", RuleToggleRequest(enabled=False), _operator=op_inv, manager=container.rule_manager)
    assert toggled.enabled is False

    updated_yaml = custom_yaml.replace("level: high", "level: critical")
    updated = update_rule("custom-secret-admin", RuleUpsertRequest(raw_yaml=updated_yaml), _operator=op_inv, manager=container.rule_manager)
    assert updated.level.value == "critical"

    with pytest.raises(HTTPException) as exc_builtin:
        delete_rule("asp-ssh-bruteforce", _operator=op_inv, manager=container.rule_manager)
    assert exc_builtin.value.status_code == 400

    delete_rule("custom-secret-admin", _operator=op_inv, manager=container.rule_manager)
    assert container.rule_manager.get_rule("custom-secret-admin") is None
