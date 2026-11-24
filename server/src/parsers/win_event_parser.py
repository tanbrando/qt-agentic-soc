"""
Windows Event Log Parser (XML from wevtutil / WinEventLog and compact JSON).
Pure, XXE-safe parser mapping Security (4624, 4625, 4672, 4688, 4720, 4726, 4732),
PowerShell (4103, 4104), and Sysmon (1, 3, 11) events into ECS v1.2.
"""

from __future__ import annotations

import ipaddress
import json
import os
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from server.src.common.schemas import EventOutcome, LogType
from server.src.parsers.base import BaseLogParser, ParserRegistry

_MAX_XML_BYTES = 65536


def _strip_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_iso_utc(raw: Optional[str]) -> Optional[datetime]:
    if not raw:
        return None
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    # Python 3.11+ handles 7-digit Windows fractional seconds, normalize just in case
    if "." in s:
        head, tail = s.split(".", 1)
        frac = ""
        rest = ""
        for idx, ch in enumerate(tail):
            if ch.isdigit():
                frac += ch
            else:
                rest = tail[idx:]
                break
        if len(frac) > 6:
            frac = frac[:6]
        s = f"{head}.{frac}{rest}"
    try:
        return _ensure_utc(datetime.fromisoformat(s))
    except ValueError:
        return None


def _clean_ip(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    val = raw.strip()
    if not val or val in ("-", "::1", "0.0.0.0") and val == "-":
        return None
    if val == "-":
        return None
    try:
        return str(ipaddress.ip_address(val))
    except ValueError:
        return None


def _clean_port(raw: Optional[str]) -> Optional[int]:
    if not raw:
        return None
    val = str(raw).strip()
    if not val or val == "-":
        return None
    try:
        p = int(val)
        return p if 0 <= p <= 65535 else None
    except ValueError:
        return None


def _clean_int(raw: Optional[str]) -> Optional[int]:
    if raw is None:
        return None
    val = str(raw).strip()
    if not val or val == "-":
        return None
    try:
        return int(val, 16) if val.lower().startswith("0x") else int(val)
    except ValueError:
        return None


def _dataset_for_channel(channel: str) -> str:
    ch = channel.lower()
    if "security" in ch:
        return "windows.security"
    if "powershell" in ch:
        return "windows.powershell"
    if "sysmon" in ch:
        return "windows.sysmon"
    if "system" in ch:
        return "windows.system"
    if "application" in ch:
        return "windows.application"
    return "windows.eventlog"


def _basename(path_val: Optional[str]) -> Optional[str]:
    if not path_val:
        return None
    cleaned = path_val.replace("\\", "/")
    return os.path.basename(cleaned) or path_val


def _parse_xml_event(line: str) -> Optional[Dict[str, Any]]:
    if len(line) > _MAX_XML_BYTES:
        return None
    upper_head = line[:512].upper()
    if "<!DOCTYPE" in upper_head or "<!ENTITY" in upper_head:
        return None

    try:
        root = ET.fromstring(line)
    except ET.ParseError:
        return None

    if _strip_ns(root.tag) != "Event":
        return None

    system_el = None
    event_data_el = None
    for child in root:
        name = _strip_ns(child.tag)
        if name == "System":
            system_el = child
        elif name in ("EventData", "UserData"):
            event_data_el = child

    if system_el is None:
        return None

    provider_name: Optional[str] = None
    event_id: Optional[int] = None
    record_id: Optional[int] = None
    channel: Optional[str] = None
    computer: Optional[str] = None
    time_created: Optional[str] = None
    exec_pid: Optional[int] = None

    for child in system_el:
        tag = _strip_ns(child.tag)
        if tag == "Provider":
            provider_name = child.attrib.get("Name")
        elif tag == "EventID":
            event_id = _clean_int(child.text)
        elif tag == "EventRecordID":
            record_id = _clean_int(child.text)
        elif tag == "Channel":
            channel = (child.text or "").strip() or None
        elif tag == "Computer":
            computer = (child.text or "").strip() or None
        elif tag == "TimeCreated":
            time_created = child.attrib.get("SystemTime")
        elif tag == "Execution":
            exec_pid = _clean_int(child.attrib.get("ProcessID"))

    data_map: Dict[str, str] = {}
    if event_data_el is not None:
        idx = 0
        for item in event_data_el:
            tag = _strip_ns(item.tag)
            if tag == "Data":
                key = item.attrib.get("Name") or f"param{idx}"
                data_map[key] = (item.text or "").strip()
                idx += 1
            else:
                for sub in item:
                    sub_key = _strip_ns(sub.tag)
                    data_map[sub_key] = (sub.text or "").strip()

    if event_id is None:
        return None

    return {
        "provider_name": provider_name,
        "event_id": event_id,
        "record_id": record_id,
        "channel": channel or "Unknown",
        "computer": computer,
        "time_created": time_created,
        "exec_pid": exec_pid,
        "data": data_map,
    }


def _parse_json_event(line: str) -> Optional[Dict[str, Any]]:
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None
    event_id = _clean_int(obj.get("EventID") or obj.get("event_id") or obj.get("Id"))
    if event_id is None:
        return None
    data = obj.get("EventData") or obj.get("data") or {}
    if not isinstance(data, dict):
        data = {}
    return {
        "provider_name": obj.get("ProviderName") or obj.get("provider_name"),
        "event_id": event_id,
        "record_id": _clean_int(obj.get("EventRecordID") or obj.get("record_id") or obj.get("RecordId")),
        "channel": str(obj.get("Channel") or obj.get("channel") or obj.get("LogName") or "Security"),
        "computer": obj.get("Computer") or obj.get("computer_name") or obj.get("MachineName"),
        "time_created": obj.get("TimeCreated") or obj.get("timestamp"),
        "exec_pid": _clean_int(obj.get("ProcessID") or obj.get("pid")),
        "data": {str(k): str(v) for k, v in data.items() if v is not None},
        "message": obj.get("Message") or obj.get("message"),
    }


@ParserRegistry.register
class WindowsEventParser(BaseLogParser):
    """Parser for Windows Event Log XML/JSON events (Security, PowerShell, Sysmon, System)."""

    @property
    def supported_log_type(self) -> LogType:
        return LogType.WINEVENT

    def can_handle(self, log_type: str, source_path: str = "") -> bool:
        if log_type == LogType.WINEVENT.value or log_type == "winevent":
            return True
        if source_path.startswith("winevt://") or "winevent" in source_path.lower():
            return True
        return False

    def parse_line(self, raw_line: str) -> Optional[Dict[str, Any]]:
        line = raw_line.strip()
        if not line:
            return None

        parsed: Optional[Dict[str, Any]] = None
        if line.startswith("<"):
            parsed = _parse_xml_event(line)
        elif line.startswith("{"):
            parsed = _parse_json_event(line)
        if parsed is None:
            return None

        event_id: int = parsed["event_id"]
        channel: str = parsed["channel"]
        provider: Optional[str] = parsed.get("provider_name")
        data: Dict[str, str] = parsed.get("data") or {}
        dataset = _dataset_for_channel(channel)

        fields: Dict[str, Any] = {
            "dataset": dataset,
            "parser": "windows_event@1",
            "winlog_channel": channel,
            "winlog_provider": provider,
            "winlog_event_id": event_id,
            "winlog_record_id": parsed.get("record_id"),
            "winlog_computer": parsed.get("computer"),
            "category": ["host"],
            "event_type": ["info"],
            "event_action": f"win_event_{event_id}",
            "event_outcome": EventOutcome.UNKNOWN.value,
        }

        ts = _parse_iso_utc(parsed.get("time_created"))
        if ts is not None:
            fields["@timestamp"] = ts

        if parsed.get("exec_pid") is not None:
            fields["pid"] = parsed["exec_pid"]

        # Map Security / PowerShell / Sysmon high-value Event IDs
        if event_id == 4625:
            # Failed Windows Logon
            fields["category"] = ["authentication"]
            fields["event_type"] = ["start"]
            fields["event_action"] = "win_logon_failed"
            fields["event_outcome"] = EventOutcome.FAILURE.value
            fields["service"] = "windows-security"
            fields["user"] = data.get("TargetUserName") or None
            fields["src_ip"] = _clean_ip(data.get("IpAddress"))
            fields["src_port"] = _clean_port(data.get("IpPort"))
            fields["winlog_logon_type"] = data.get("LogonType") or None
            fields["failure_reason"] = data.get("SubStatus") or data.get("Status") or data.get("FailureReason")
            fields["body_message"] = (
                f"Windows Logon Failed (4625) user={data.get('TargetUserName', '?')} "
                f"src={data.get('IpAddress', '-')} logon_type={data.get('LogonType', '?')}"
            )
        elif event_id == 4624:
            # Successful Windows Logon
            fields["category"] = ["authentication"]
            fields["event_type"] = ["start"]
            fields["event_action"] = "win_logon_success"
            fields["event_outcome"] = EventOutcome.SUCCESS.value
            fields["service"] = "windows-security"
            fields["user"] = data.get("TargetUserName") or None
            fields["src_ip"] = _clean_ip(data.get("IpAddress"))
            fields["src_port"] = _clean_port(data.get("IpPort"))
            fields["winlog_logon_type"] = data.get("LogonType") or None
            fields["body_message"] = (
                f"Windows Logon Success (4624) user={data.get('TargetUserName', '?')} "
                f"src={data.get('IpAddress', '-')} logon_type={data.get('LogonType', '?')}"
            )
        elif event_id == 4672:
            fields["category"] = ["authentication", "iam"]
            fields["event_type"] = ["info"]
            fields["event_action"] = "win_special_privileges"
            fields["event_outcome"] = EventOutcome.SUCCESS.value
            fields["service"] = "windows-security"
            fields["user"] = data.get("SubjectUserName") or None
            fields["body_message"] = f"Special Privileges Assigned (4672) to {data.get('SubjectUserName', '?')}"
        elif event_id == 4688:
            # Process Creation (Security)
            proc_path = data.get("NewProcessName")
            cmd_line = data.get("CommandLine") or proc_path
            fields["category"] = ["process"]
            fields["event_type"] = ["start"]
            fields["event_action"] = "win_process_created"
            fields["event_outcome"] = EventOutcome.SUCCESS.value
            fields["user"] = data.get("SubjectUserName") or data.get("TargetUserName") or None
            fields["service"] = _basename(proc_path) or "process"
            fields["pid"] = _clean_int(data.get("NewProcessId")) or fields.get("pid")
            fields["command"] = cmd_line
            if proc_path:
                fields["file_path"] = proc_path
                fields["file_name"] = _basename(proc_path)
            fields["body_message"] = f"Process Created (4688): {cmd_line or proc_path or ''}"
        elif event_id in (4720, 4726, 4732):
            action_map = {
                4720: ("win_user_created", ["creation"]),
                4726: ("win_user_deleted", ["deletion"]),
                4732: ("win_group_member_added", ["change"]),
            }
            act, ev_t = action_map[event_id]
            fields["category"] = ["iam"]
            fields["event_type"] = ev_t
            fields["event_action"] = act
            fields["event_outcome"] = EventOutcome.SUCCESS.value
            fields["service"] = "windows-security"
            fields["user"] = data.get("TargetUserName") or data.get("SubjectUserName") or None
            fields["target_user"] = data.get("TargetUserName") or None
            fields["body_message"] = (
                f"{act} ({event_id}) target={data.get('TargetUserName', '?')} "
                f"by={data.get('SubjectUserName', '?')}"
            )
        elif event_id in (4104, 4103) and ("powershell" in channel.lower() or "powershell" in (provider or "").lower()):
            script_text = data.get("ScriptBlockText") or data.get("Payload") or parsed.get("message") or ""
            fields["dataset"] = "windows.powershell"
            fields["category"] = ["process"]
            fields["event_type"] = ["info"]
            fields["event_action"] = "powershell_script_block" if event_id == 4104 else "powershell_module_log"
            fields["event_outcome"] = EventOutcome.SUCCESS.value
            fields["service"] = "powershell.exe"
            fields["command"] = script_text[:4096] if script_text else None
            fields["file_path"] = data.get("Path") or None
            fields["body_message"] = script_text[:512] if script_text else f"PowerShell Event {event_id}"
        elif "sysmon" in channel.lower() or "sysmon" in (provider or "").lower():
            fields["dataset"] = "windows.sysmon"
            if event_id == 1:
                img = data.get("Image")
                cmd = data.get("CommandLine") or img
                fields["category"] = ["process"]
                fields["event_type"] = ["start"]
                fields["event_action"] = "sysmon_process_create"
                fields["event_outcome"] = EventOutcome.SUCCESS.value
                fields["service"] = _basename(img) or "sysmon"
                fields["user"] = data.get("User") or None
                fields["pid"] = _clean_int(data.get("ProcessId")) or fields.get("pid")
                fields["command"] = cmd
                fields["file_path"] = img
                fields["file_name"] = _basename(img)
                fields["file_hash"] = data.get("Hashes") or None
                fields["body_message"] = f"Sysmon ProcessCreate (1): {cmd or img or ''}"
            elif event_id == 3:
                img = data.get("Image")
                fields["category"] = ["network"]
                fields["event_type"] = ["connection", "start"]
                fields["event_action"] = "sysmon_network_connect"
                fields["event_outcome"] = EventOutcome.SUCCESS.value
                fields["service"] = _basename(img) or "sysmon"
                fields["user"] = data.get("User") or None
                fields["src_ip"] = _clean_ip(data.get("SourceIp"))
                fields["src_port"] = _clean_port(data.get("SourcePort"))
                fields["dst_ip"] = _clean_ip(data.get("DestinationIp"))
                fields["dst_port"] = _clean_port(data.get("DestinationPort"))
                fields["network_transport"] = (data.get("Protocol") or "").lower() or None
                fields["network_direction"] = "outbound" if str(data.get("Initiated", "")).lower() == "true" else "inbound"
                fields["body_message"] = (
                    f"Sysmon NetworkConnect (3): {data.get('SourceIp', '?')} -> "
                    f"{data.get('DestinationIp', '?')}:{data.get('DestinationPort', '?')}"
                )
            elif event_id == 11:
                target_file = data.get("TargetFilename")
                fields["category"] = ["file"]
                fields["event_type"] = ["creation"]
                fields["event_action"] = "sysmon_file_create"
                fields["event_outcome"] = EventOutcome.SUCCESS.value
                fields["service"] = _basename(data.get("Image")) or "sysmon"
                fields["file_path"] = target_file
                fields["file_name"] = _basename(target_file)
                fields["body_message"] = f"Sysmon FileCreate (11): {target_file or ''}"
        else:
            fields["service"] = provider or channel
            fields["user"] = data.get("TargetUserName") or data.get("SubjectUserName") or None
            fields["src_ip"] = _clean_ip(data.get("IpAddress") or data.get("SourceIp"))
            fields["body_message"] = parsed.get("message") or f"Windows Event {event_id} ({channel})"

        return fields

    def parse_with_meta(
        self,
        message: str,
        meta: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        fields = self.parse_line(message)
        if fields is None:
            return None

        collected_raw = meta["collected_at"]
        received_raw = meta.get("received_at") or collected_raw
        collected_at = _ensure_utc(
            datetime.fromisoformat(collected_raw)
            if isinstance(collected_raw, str)
            else collected_raw
        )
        received_at = _ensure_utc(
            datetime.fromisoformat(received_raw)
            if isinstance(received_raw, str)
            else received_raw
        )
        tol = int(meta.get("future_tolerance_seconds", 300))

        if "@timestamp" not in fields:
            fields["@timestamp"] = collected_at
            fields["ts_clamped"] = False
        elif fields["@timestamp"] > received_at + timedelta(seconds=tol):
            fields["@timestamp"] = collected_at
            fields["ts_clamped"] = True
        else:
            fields["ts_clamped"] = False

        return fields
