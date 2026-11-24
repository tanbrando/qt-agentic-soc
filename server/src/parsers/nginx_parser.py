"""
Nginx Access & Error Log Parser.
Handles standard Nginx combined/main access logs (dataset: nginx.access)
and Nginx error logs (dataset: nginx.error) with linear-time ReDoS-safe regexes.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from server.src.common.schemas import EventOutcome, LogType
from server.src.parsers.base import BaseLogParser, ParserRegistry

# Standard Nginx combined / extended access log (optional trailing fields like upstream time)
NGINX_ACCESS_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<req>[^"]*)"\s+(?P<status>\d{3})\s+(?P<size>\S+)\s+'
    r'"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)"(?:\s+.*)?$'
)

# Standard Nginx error log:
# 2026/11/24 10:15:01 [error] 1234#1234: *56 open() "/var/www/.env" failed, client: 203.0.113.5, server: example.com, request: "GET /.env HTTP/1.1"
NGINX_ERROR_RE = re.compile(
    r"^(?P<ts>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"\[(?P<level>[a-z]+)\]\s+(?P<pid>\d+)#(?P<tid>\d+):\s+"
    r"(?:\*(?P<cid>\d+)\s+)?(?P<msg>.+)$"
)

_CLIENT_IP_RE = re.compile(r"\bclient:\s*(?P<ip>[^\s,]+)")
_REQUEST_RE = re.compile(r'\brequest:\s*"(?P<req>[^"]*)"')


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _valid_ip(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    try:
        return str(ipaddress.ip_address(raw.strip()))
    except ValueError:
        return None


@ParserRegistry.register
class NginxLogParser(BaseLogParser):
    """Parser for Nginx access and error logs."""

    @property
    def supported_log_type(self) -> LogType:
        return LogType.NGINX

    def can_handle(self, log_type: str, source_path: str = "") -> bool:
        if log_type == LogType.NGINX.value or log_type == "nginx":
            return True
        lower_path = source_path.lower()
        if "nginx" in lower_path and ("access" in lower_path or "error" in lower_path):
            return True
        return False

    def _parse_access(self, line: str) -> Optional[Dict[str, Any]]:
        m = NGINX_ACCESS_RE.match(line)
        if not m:
            return None

        try:
            parsed_ts = datetime.strptime(m.group("ts"), "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            return None

        status_code = int(m.group("status"))
        outcome = EventOutcome.SUCCESS.value if status_code < 400 else EventOutcome.FAILURE.value
        req_parts = m.group("req").split()
        if len(req_parts) >= 2:
            http_method, url_original = req_parts[0], req_parts[1]
        else:
            http_method, url_original = "", ""

        fields: Dict[str, Any] = {
            "@timestamp": parsed_ts.astimezone(timezone.utc),
            "dataset": "nginx.access",
            "category": ["web"],
            "event_type": ["access"],
            "event_action": "http_request",
            "event_outcome": outcome,
            "parser": "nginx_access@1",
            "service": "nginx",
            "src_ip": _valid_ip(m.group("ip")),
            "http_method": http_method,
            "url_original": url_original,
            "http_status": status_code,
            "user_agent_original": m.group("ua"),
            "body_message": f"{http_method} {url_original} -> {status_code}",
        }
        user = m.group("user")
        if user and user != "-":
            fields["user"] = user
        return fields

    def _parse_error(self, line: str, tz_name: str = "Asia/Ho_Chi_Minh") -> Optional[Dict[str, Any]]:
        m = NGINX_ERROR_RE.match(line)
        if not m:
            return None

        try:
            naive_ts = datetime.strptime(m.group("ts"), "%Y/%m/%d %H:%M:%S")
        except ValueError:
            return None

        try:
            tz = ZoneInfo(tz_name)
        except (ZoneInfoNotFoundError, ValueError):
            tz = timezone.utc
        parsed_ts = naive_ts.replace(tzinfo=tz).astimezone(timezone.utc)

        msg = m.group("msg")
        level = m.group("level")
        client_m = _CLIENT_IP_RE.search(msg)
        req_m = _REQUEST_RE.search(msg)

        http_method = None
        url_original = None
        if req_m:
            parts = req_m.group("req").split()
            if len(parts) >= 2:
                http_method, url_original = parts[0], parts[1]

        fields: Dict[str, Any] = {
            "@timestamp": parsed_ts,
            "dataset": "nginx.error",
            "category": ["web"],
            "event_type": ["error"],
            "event_action": "nginx_error",
            "event_outcome": EventOutcome.FAILURE.value,
            "parser": "nginx_error@1",
            "service": "nginx",
            "pid": int(m.group("pid")),
            "src_ip": _valid_ip(client_m.group("ip")) if client_m else None,
            "body_message": msg,
            "asp_extra": {"nginx_error_level": level},
        }
        if http_method:
            fields["http_method"] = http_method
        if url_original:
            fields["url_original"] = url_original
        return fields

    def parse_line(self, raw_line: str) -> Optional[Dict[str, Any]]:
        line = raw_line.strip()
        if not line:
            return None
        return self._parse_access(line) or self._parse_error(line)

    def parse_with_meta(
        self,
        message: str,
        meta: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        line = message.strip()
        if not line:
            return None

        agent_meta = meta.get("agent") or {}
        tz_name = agent_meta.get("timezone") or meta.get("default_timezone", "Asia/Ho_Chi_Minh")
        fields = self._parse_access(line) or self._parse_error(line, tz_name=tz_name)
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

        if fields["@timestamp"] > received_at + timedelta(seconds=tol):
            fields["@timestamp"] = collected_at
            fields["ts_clamped"] = True
        else:
            fields["ts_clamped"] = False

        return fields
