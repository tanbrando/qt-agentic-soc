"""
Linux Firewall Log Parser (UFW & iptables / netfilter kernel logs).
Extracts source/destination IPs, ports, transport protocol, and allow/block actions into ECS v1.2.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from typing import Any, Dict, Optional

from server.src.common.schemas import EventOutcome, LogType
from server.src.parsers.base import BaseLogParser, ParserRegistry
from server.src.parsers.common import parse_syslog_header, resolve_syslog_timestamp

_UFW_ACTION_RE = re.compile(r"\[UFW\s+(?P<action>BLOCK|ALLOW|AUDIT|LIMIT BLOCK)\]")
_KV_RE = re.compile(r"\b(?P<k>IN|OUT|SRC|DST|PROTO|SPT|DPT)=(?P<v>\S*)")


def _valid_ip(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    try:
        return str(ipaddress.ip_address(raw.strip()))
    except ValueError:
        return None


def _valid_port(raw: Optional[str]) -> Optional[int]:
    if not raw:
        return None
    try:
        p = int(raw.strip())
        return p if 0 <= p <= 65535 else None
    except ValueError:
        return None


def _looks_like_firewall_line(body: str) -> bool:
    if "[UFW " in body:
        return True
    return "SRC=" in body and "DST=" in body and "PROTO=" in body


@ParserRegistry.register
class LinuxFirewallParser(BaseLogParser):
    """Parser for UFW (/var/log/ufw.log) and kernel iptables/netfilter firewall logs."""

    @property
    def supported_log_type(self) -> LogType:
        return LogType.FIREWALL

    def can_handle(self, log_type: str, source_path: str = "") -> bool:
        if log_type in (LogType.FIREWALL.value, "firewall", LogType.KERNEL.value):
            return True
        lower_path = source_path.lower()
        if "ufw" in lower_path or "firewall" in lower_path or "iptables" in lower_path:
            return True
        return False

    def _extract_firewall_fields(self, body: str) -> Optional[Dict[str, Any]]:
        if not _looks_like_firewall_line(body):
            return None

        kv: Dict[str, str] = {}
        for match in _KV_RE.finditer(body):
            kv[match.group("k")] = match.group("v")

        src_ip = _valid_ip(kv.get("SRC"))
        dst_ip = _valid_ip(kv.get("DST"))
        if not src_ip and not dst_ip:
            return None

        ufw_m = _UFW_ACTION_RE.search(body)
        if ufw_m:
            raw_act = ufw_m.group("action").upper()
            if "BLOCK" in raw_act:
                action = "firewall_block"
                outcome = EventOutcome.FAILURE.value
                ev_type = ["connection", "denied"]
            elif "ALLOW" in raw_act:
                action = "firewall_allow"
                outcome = EventOutcome.SUCCESS.value
                ev_type = ["connection", "allowed"]
            else:
                action = "firewall_audit"
                outcome = EventOutcome.UNKNOWN.value
                ev_type = ["connection", "info"]
        else:
            upper_body = body.upper()
            if "DROP" in upper_body or "REJECT" in upper_body or "BLOCK" in upper_body:
                action = "firewall_block"
                outcome = EventOutcome.FAILURE.value
                ev_type = ["connection", "denied"]
            elif "ACCEPT" in upper_body or "ALLOW" in upper_body:
                action = "firewall_allow"
                outcome = EventOutcome.SUCCESS.value
                ev_type = ["connection", "allowed"]
            else:
                action = "firewall_packet"
                outcome = EventOutcome.UNKNOWN.value
                ev_type = ["connection", "info"]

        in_iface = kv.get("IN", "")
        out_iface = kv.get("OUT", "")
        if in_iface and not out_iface:
            direction = "inbound"
        elif out_iface and not in_iface:
            direction = "outbound"
        else:
            direction = "internal"

        proto = kv.get("PROTO", "").lower() or None

        return {
            "dataset": "linux.firewall",
            "category": ["network"],
            "event_type": ev_type,
            "event_action": action,
            "event_outcome": outcome,
            "parser": "linux_firewall@1",
            "service": "ufw" if ufw_m else "iptables",
            "src_ip": src_ip,
            "src_port": _valid_port(kv.get("SPT")),
            "dst_ip": dst_ip,
            "dst_port": _valid_port(kv.get("DPT")),
            "network_transport": proto,
            "network_direction": direction,
            "body_message": body,
            "asp_extra": {
                "firewall_in_iface": in_iface or None,
                "firewall_out_iface": out_iface or None,
            },
        }

    def parse_line(self, raw_line: str) -> Optional[Dict[str, Any]]:
        line = raw_line.strip()
        if not line:
            return None
        header = parse_syslog_header(line)
        body = header.msg if header is not None else line
        return self._extract_firewall_fields(body)

    def parse_with_meta(
        self,
        message: str,
        meta: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        line = message.strip()
        if not line:
            return None

        header = parse_syslog_header(line)
        body = header.msg if header is not None else line
        fields = self._extract_firewall_fields(body)
        if fields is None:
            return None

        if header is not None:
            collected_raw = meta["collected_at"]
            received_raw = meta.get("received_at") or collected_raw
            collected_at = (
                datetime.fromisoformat(collected_raw)
                if isinstance(collected_raw, str)
                else collected_raw
            )
            received_at = (
                datetime.fromisoformat(received_raw)
                if isinstance(received_raw, str)
                else received_raw
            )
            agent_meta = meta.get("agent") or {}
            event_ts, ts_clamped = resolve_syslog_timestamp(
                ts_raw=header.ts_raw,
                is_iso=header.is_iso,
                collected_at=collected_at,
                received_at=received_at,
                agent_timezone=agent_meta.get("timezone"),
                default_timezone=meta.get("default_timezone", "Asia/Ho_Chi_Minh"),
                future_tolerance_seconds=int(meta.get("future_tolerance_seconds", 300)),
            )
            fields["@timestamp"] = event_ts
            fields["ts_clamped"] = ts_clamped

        return fields
