"""
Tests for KQL-lite query parser (SQL compilation + InMemory predicate parity),
Database Event Stats (/api/v1/events/stats), and Agent Fleet Health (/api/v1/agents).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from fastapi import HTTPException

import server.src.parsers  # noqa: F401
from server.src.api.dependencies import reset_container
from server.src.api.v1.agents import list_agents_fleet
from server.src.api.v1.events import get_events_stats, list_events
from server.src.common.kql import KQLParseError, compile_kql_to_sql
from server.src.common.schemas import (
    AgentMetadata,
    IngestBatchRequest,
    LogType,
    RawEventFileMeta,
    RawLogEvent,
)
from server.src.common.security import generate_token, hash_secret


def test_kql_sql_compilation_and_injection_safety():
    sql, params = compile_kql_to_sql(
        'event.dataset:windows.security AND winlog.event_id:4625 AND NOT source.ip:10.0.0.0/8'
    )
    assert "dataset = %s" in sql
    assert "source_ip <<= %s::inet" in sql
    assert "windows.security" in params
    assert "10.0.0.0/8" in params

    # Numeric comparison and wildcard
    sql2, params2 = compile_kql_to_sql("http.response.status_code>=400 AND url.original:*select*")
    assert "::double precision >= %s" in sql2
    assert 400.0 in params2
    assert "%select%" in params2

    # SQL injection payload in field name must fail validation
    with pytest.raises(KQLParseError):
        compile_kql_to_sql("source.ip;DROP TABLE events;:1.2.3.4")

    # Bad CIDR raises KQLParseError
    with pytest.raises(KQLParseError):
        compile_kql_to_sql("source.ip:999.999.999.999/33")


def test_kql_query_stats_and_fleet_health_e2e():
    container = reset_container(force_memory=True)
    tok = generate_token()
    op = container.auth_repo.create_operator("op-kql", hash_secret(tok), ["read"])

    now = datetime.now(timezone.utc)
    # Register 4 agents covering all fleet states: online, silent, never_seen, revoked
    container.auth_repo.create_agent("win-01", hash_secret("k1"), hostname="WIN-SRV01")
    container.auth_repo.touch_agent_last_seen(
        "win-01",
        now - timedelta(seconds=15),
        hostname="WIN-SRV01",
        ip_addresses=["10.0.0.21"],
        agent_version="0.1.0",
    )

    container.auth_repo.create_agent("web-01", hash_secret("k2"), hostname="ubuntu-web")
    container.auth_repo.touch_agent_last_seen("web-01", now - timedelta(minutes=10))

    container.auth_repo.create_agent("db-01", hash_secret("k3"), hostname="db-host")

    container.auth_repo.create_agent("old-01", hash_secret("k4"), hostname="old-host")
    container.auth_repo.revoke_agent("old-01")

    # Ingest mixed logs from win-01 and web-01
    win_xml = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        f'<System><EventID>4625</EventID><TimeCreated SystemTime="{now.strftime("%Y-%m-%dT%H:%M:%S.000000Z")}"/>'
        '<EventRecordID>1</EventRecordID><Channel>Security</Channel></System>'
        '<EventData><Data Name="TargetUserName">Administrator</Data><Data Name="IpAddress">203.0.113.88</Data></EventData></Event>'
    )
    batch_win = IngestBatchRequest(
        batch_id="b-win",
        sent_at=now,
        agent=AgentMetadata(id="win-01", hostname="WIN-SRV01", version="0.1.0", ip=["10.0.0.21"], timezone="UTC"),
        events=[
            RawLogEvent(
                log_type=LogType.WINEVENT,
                file=RawEventFileMeta(path="winevt://Security", device=0, inode=1, stream_id="winevt-v1", offset=1),
                collected_at=now,
                message=win_xml,
            )
        ],
    )
    batch_web = IngestBatchRequest(
        batch_id="b-web",
        sent_at=now,
        agent=AgentMetadata(id="web-01", hostname="ubuntu-web", version="0.1.0", ip=["10.0.0.22"], timezone="UTC"),
        events=[
            RawLogEvent(
                log_type=LogType.NGINX,
                file=RawEventFileMeta(path="/var/log/nginx/access.log", device=1, inode=2, stream_id="s1", offset=0),
                collected_at=now,
                message=f'198.51.100.66 - - [{now.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "GET /api?id=1%20UNION%20SELECT HTTP/1.1" 404 123 "-" "sqlmap"',
            ),
            RawLogEvent(
                log_type=LogType.FIREWALL,
                file=RawEventFileMeta(path="/var/log/ufw.log", device=1, inode=3, stream_id="s1", offset=0),
                collected_at=now,
                message=f'{now.strftime("%b %d %H:%M:%S")} ubuntu-web kernel: [1.0] [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.99 DST=10.0.0.22 PROTO=TCP SPT=50000 DPT=22 SYN',
            ),
        ],
    )
    container.ingestion_service.ingest_batch(batch_win)
    container.ingestion_service.ingest_batch(batch_web)

    # KQL queries via /api/v1/events
    res_win = list_events(q="event.dataset:windows.security AND winlog.event_id:4625", _operator=op, repo=container.log_repo)
    assert len(res_win) == 1 and res_win[0].user.name == "Administrator"

    res_cidr = list_events(q="source.ip:203.0.113.0/24 AND NOT event.action:firewall_block", _operator=op, repo=container.log_repo)
    assert len(res_cidr) == 1 and res_cidr[0].event.dataset == "windows.security"

    res_http = list_events(q="http.response.status_code>=400 AND url.original:*UNION*", _operator=op, repo=container.log_repo)
    assert len(res_http) == 1 and res_http[0].event.dataset == "nginx.access"

    # Bad KQL returns 422
    with pytest.raises(HTTPException) as exc_422:
        list_events(q="((unclosed", _operator=op, repo=container.log_repo)
    assert exc_422.value.status_code == 422

    # /api/v1/events/stats
    stats = get_events_stats(_operator=op, repo=container.log_repo)
    assert stats.total_events == 3
    assert stats.events_last_24h == 3
    ds_labels = {d["label"] for d in stats.datasets}
    assert {"windows.security", "nginx.access", "linux.firewall"} == ds_labels

    # /api/v1/agents
    fleet = list_agents_fleet(_operator=op, auth_repo=container.auth_repo, log_repo=container.log_repo)
    by_id = {a.id: a for a in fleet}
    assert by_id["win-01"].status == "online"
    assert by_id["win-01"].ip_addresses == ["10.0.0.21"]
    assert by_id["win-01"].total_events == 1
    assert by_id["win-01"].datasets == ["windows.security"]
    assert by_id["web-01"].status == "silent"
    assert by_id["web-01"].total_events == 2
    assert by_id["db-01"].status == "never_seen"
    assert by_id["old-01"].status == "revoked"


def test_kql_stats_and_fleet_on_live_postgres():
    import os
    import secrets
    import psycopg
    from server.src.repositories.postgres import PostgresAuthRepository, PostgresLogRepository
    from server.src.parsers.base import ParserRegistry
    from tools.asp_migrate import run_migrations

    db_url = os.environ.get("ASP_DB_URL")
    if not db_url:
        pytest.skip("ASP_DB_URL is not set; skipping live Postgres KQL test")

    run_migrations(db_url=db_url)
    log_repo = PostgresLogRepository(db_url)
    auth_repo = PostgresAuthRepository(db_url)

    agent_id = f"kql-pg-{secrets.token_hex(4)}"
    now = datetime.now(timezone.utc)
    try:
        auth_repo.create_agent(agent_id, hash_secret(f"k-{agent_id}"), hostname="pg-win-host")
        auth_repo.touch_agent_last_seen(
            agent_id,
            now,
            hostname="pg-win-host",
            ip_addresses=["10.20.30.40"],
            agent_version="0.1.0",
        )
        win_xml = (
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            f'<System><EventID>4625</EventID><TimeCreated SystemTime="{now.strftime("%Y-%m-%dT%H:%M:%S.000000Z")}"/>'
            '<EventRecordID>7001</EventRecordID><Channel>Security</Channel></System>'
            '<EventData><Data Name="TargetUserName">PgAdminTest</Data><Data Name="IpAddress">203.0.113.199</Data></EventData></Event>'
        )
        batch = IngestBatchRequest(
            batch_id=f"b-{agent_id}",
            sent_at=now,
            agent=AgentMetadata(id=agent_id, hostname="pg-win-host", version="0.1.0", ip=["10.20.30.40"], timezone="UTC"),
            events=[
                RawLogEvent(
                    log_type=LogType.WINEVENT,
                    file=RawEventFileMeta(path="winevt://Security", device=0, inode=99, stream_id=agent_id, offset=7001),
                    collected_at=now,
                    message=win_xml,
                )
            ],
        )
        log_repo.save_batch_with_parser(
            batch,
            lambda raw, ag, uid, ts: ParserRegistry.parse_raw_event(raw, ag, uid, ts),
            now,
        )

        # Verify KQL CIDR + JSONB field + free-text against real PostgreSQL 17
        rows = log_repo.list_events(
            q=f'agent.id:{agent_id} AND source.ip:203.0.113.0/24 AND winlog.event_id:4625 AND "PgAdminTest"',
            limit=10,
        )
        assert len(rows) == 1
        assert rows[0].event.dataset == "windows.security"

        stats = log_repo.get_event_stats()
        assert stats["total_events"] >= 1

        counts = log_repo.get_agent_event_counts(now - timedelta(hours=1))
        assert counts[agent_id]["total_events"] == 1
        assert "windows.security" in counts[agent_id]["datasets"]

        agents = {a.id: a for a in auth_repo.list_agents()}
        assert agents[agent_id].ip_addresses == ["10.20.30.40"]
        assert agents[agent_id].agent_version == "0.1.0"
    finally:
        with psycopg.connect(db_url) as conn:
            with conn.transaction():
                conn.execute("DELETE FROM events WHERE agent_id = %s", (agent_id,))
                conn.execute("DELETE FROM events_raw WHERE agent_id = %s", (agent_id,))
                conn.execute("DELETE FROM agents WHERE id = %s", (agent_id,))
