"""
Unit tests for WinEventChannelPoller in client/collector.py using mocked wevtutil output.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import List

from client.collector import AgentStateStore, WinEventChannelPoller
from server.src.common.schemas import LogType, compute_event_id


def _xml_event(record_id: int, event_id: int = 4625) -> str:
    return (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">\n'
        f'  <System><EventID>{event_id}</EventID><EventRecordID>{record_id}</EventRecordID>'
        '  <Channel>Security</Channel></System>\n'
        '</Event>'
    )


def test_win_event_poller_bookmarks_and_streams_incrementally(tmp_path: Path):
    calls: List[List[str]] = []

    def fake_runner(cmd, **_kwargs):
        calls.append(cmd)
        if "/c:1" in cmd and "/rd:true" in cmd:
            return SimpleNamespace(returncode=0, stdout=_xml_event(100), stderr="")
        if "*[System[EventRecordID>100]]" in " ".join(cmd):
            return SimpleNamespace(
                returncode=0,
                stdout=_xml_event(101) + "\n" + _xml_event(102, 4624),
                stderr="",
            )
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    state_store = AgentStateStore(tmp_path / "state.json")
    poller = WinEventChannelPoller(
        channel="Security",
        log_type=LogType.WINEVENT,
        state_store=state_store,
        start_position="end",
        runner=fake_runner,
        platform_name="nt",
    )

    assert state_store.sources["winevt://Security"].offset == 100

    recs = poller.poll()
    assert len(recs) == 2
    assert recs[0].event.file.offset == 101
    assert recs[1].event.file.offset == 102
    assert "\n" not in recs[0].event.message

    # Deterministic event_uid matches schema contract
    uid_a = compute_event_id(
        "win-01",
        recs[0].event.file.device,
        recs[0].event.file.inode,
        recs[0].event.file.stream_id,
        recs[0].event.file.offset,
    )
    uid_b = compute_event_id(
        "win-01",
        recs[1].event.file.device,
        recs[1].event.file.inode,
        recs[1].event.file.stream_id,
        recs[1].event.file.offset,
    )
    assert uid_a != uid_b

    # Commit bookmark and verify next poll queries > 102
    state_store.commit([r.commit_point for r in recs])
    reloaded = AgentStateStore(tmp_path / "state.json")
    assert reloaded.sources["winevt://Security"].offset == 102
    assert poller.poll() == []


def test_win_event_poller_handles_access_denied_and_posix_gracefully(tmp_path: Path):
    def denied_runner(cmd, **_kwargs):
        return SimpleNamespace(returncode=5, stdout="", stderr="Access is denied.")

    state_store = AgentStateStore(tmp_path / "state.json")
    poller = WinEventChannelPoller(
        channel="Security",
        log_type=LogType.WINEVENT,
        state_store=state_store,
        start_position="end",
        runner=denied_runner,
        platform_name="nt",
    )
    assert poller.poll() == []

    # Non-Windows platform does not invoke wevtutil
    invoked = []
    poller_posix = WinEventChannelPoller(
        channel="System",
        log_type=LogType.WINEVENT,
        state_store=state_store,
        runner=lambda *a, **kw: invoked.append(a),
        platform_name="posix",
    )
    assert poller_posix.poll() == []
    assert invoked == []
