"""
Safe KQL-lite (Kibana Query Language subset) Parser & Compiler.
Translates expressions such as:
  event.dataset:windows.security AND winlog.event_id:4625 AND NOT source.ip:10.0.0.0/8
  http.response.status_code>=400 AND url.original:*select*
  "Failed password" OR nmap
into BOTH:
  1. Parameterized PostgreSQL SQL clauses (%s placeholders, zero SQL injection surface)
  2. Pure Python ECSEvent predicates for InMemoryLogRepository parity.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Literal, Optional, Tuple

from server.src.common.schemas import ECSEvent
from server.src.engine.generic_rules import extract_ecs_field

_SAFE_FIELD_RE = re.compile(r"^[a-zA-Z0-9_@]+(\.[a-zA-Z0-9_@]+)*$")
_NUMERIC_RE = re.compile(r"^-?[0-9]+(\.[0-9]+)?$")

# Indexed top-level columns in PostgreSQL `events` table
_INDEXED_COLUMNS: Dict[str, Tuple[str, str]] = {
    "host.name": ("host_name", "text"),
    "hostname": ("host_name", "text"),
    "source.ip": ("source_ip", "inet"),
    "src_ip": ("source_ip", "inet"),
    "user.name": ("user_name", "text"),
    "user": ("user_name", "text"),
    "process.name": ("process_name", "text"),
    "service": ("process_name", "text"),
    "event.action": ("action", "text"),
    "action": ("action", "text"),
    "event.dataset": ("dataset", "text"),
    "dataset": ("dataset", "text"),
    "agent.id": ("agent_id", "text"),
    "event.outcome": ("outcome", "text"),
    "outcome": ("outcome", "text"),
    "asp.parse_status": ("parse_status", "text"),
    "parse_status": ("parse_status", "text"),
}

_FIELD_ALIAS_MAP: Dict[str, str] = {
    "hostname": "host.name",
    "src_ip": "source.ip",
    "user": "user.name",
    "service": "process.name",
    "action": "event.action",
    "dataset": "event.dataset",
    "outcome": "event.outcome",
    "parse_status": "asp.parse_status",
}


class KQLParseError(ValueError):
    """Raised when a KQL-lite query string has invalid syntax or invalid filter values."""


@dataclass(frozen=True)
class KQLNode:
    kind: Literal["and", "or", "not", "field", "text"]
    value: Any


def _escape_like(val: str) -> str:
    return val.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _wildcard_to_like(pattern: str) -> str:
    return _escape_like(pattern).replace("*", "%")


def _wildcard_to_regex(pattern: str) -> re.Pattern[str]:
    parts = [re.escape(part) for part in pattern.split("*")]
    return re.compile("^" + ".*".join(parts) + "$", re.IGNORECASE | re.DOTALL)


def _tokenize_kql(query: str) -> List[Tuple[str, str]]:
    """
    Tokenizes a KQL-lite string into (kind, value) tuples.
    Kinds: LPAREN, RPAREN, OP (:, >=, <=, >, <, =), QUOTED, WORD.
    """
    tokens: List[Tuple[str, str]] = []
    i = 0
    n = len(query)
    while i < n:
        ch = query[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "(":
            tokens.append(("LPAREN", "("))
            i += 1
            continue
        if ch == ")":
            tokens.append(("RPAREN", ")"))
            i += 1
            continue
        if query[i : i + 2] in (">=", "<="):
            tokens.append(("OP", query[i : i + 2]))
            i += 2
            continue
        if ch in (":", ">", "<", "="):
            tokens.append(("OP", ch))
            i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            i += 1
            buf: List[str] = []
            closed = False
            while i < n:
                if query[i] == "\\" and i + 1 < n:
                    buf.append(query[i + 1])
                    i += 2
                    continue
                if query[i] == quote:
                    closed = True
                    i += 1
                    break
                buf.append(query[i])
                i += 1
            if not closed:
                raise KQLParseError(f"Unterminated quoted string starting with {quote}")
            tokens.append(("QUOTED", "".join(buf)))
            continue

        # Bare word (stops at whitespace, parens, or operators; allows IPv6/CIDR when after ':')
        start = i
        while i < n and not query[i].isspace() and query[i] not in ("(", ")", ":", ">", "<", "="):
            i += 1
        word = query[start:i]
        if word:
            tokens.append(("WORD", word))

    return tokens


def parse_kql(query: str) -> KQLNode:
    """Parses a KQL-lite query string into an AST."""
    if not query or not query.strip():
        raise KQLParseError("Empty KQL query")

    tokens = _tokenize_kql(query)
    if not tokens:
        raise KQLParseError("Empty KQL query")

    idx = 0
    n = len(tokens)

    def _peek(offset: int = 0) -> Optional[Tuple[str, str]]:
        pos = idx + offset
        return tokens[pos] if pos < n else None

    def _consume() -> Tuple[str, str]:
        nonlocal idx
        tok = tokens[idx]
        idx += 1
        return tok

    def _is_kw(tok: Optional[Tuple[str, str]], kw: str) -> bool:
        return tok is not None and tok[0] == "WORD" and tok[1].upper() == kw

    def _parse_or() -> KQLNode:
        node = _parse_and()
        while _is_kw(_peek(), "OR"):
            _consume()
            rhs = _parse_and()
            node = KQLNode("or", (node, rhs))
        return node

    def _parse_and() -> KQLNode:
        node = _parse_not()
        while True:
            nxt = _peek()
            if nxt is None or nxt[0] == "RPAREN" or _is_kw(nxt, "OR"):
                break
            if _is_kw(nxt, "AND"):
                _consume()
            rhs = _parse_not()
            node = KQLNode("and", (node, rhs))
        return node

    def _parse_not() -> KQLNode:
        if _is_kw(_peek(), "NOT"):
            _consume()
            return KQLNode("not", _parse_not())
        return _parse_primary()

    def _read_value_after_op() -> str:
        tok = _peek()
        if tok is None or tok[0] in ("RPAREN", "LPAREN"):
            raise KQLParseError("Expected value after operator")
        if tok[0] == "QUOTED":
            return _consume()[1]
        # Re-stitch IPv6 addresses like ::1 or 2001:db8::1 that contain ':' tokens
        parts: List[str] = []
        while True:
            cur = _peek()
            if cur is None:
                break
            if cur[0] == "WORD" and cur[1].upper() in ("AND", "OR", "NOT") and parts:
                break
            if cur[0] == "WORD":
                parts.append(_consume()[1])
            elif cur[0] == "OP" and cur[1] == ":":
                parts.append(_consume()[1])
            else:
                break
        if not parts:
            raise KQLParseError("Expected value after operator")
        return "".join(parts)

    def _parse_primary() -> KQLNode:
        tok = _peek()
        if tok is None:
            raise KQLParseError("Unexpected end of KQL query")
        if tok[0] == "LPAREN":
            _consume()
            inner = _parse_or()
            if _peek() is None or _peek()[0] != "RPAREN":  # type: ignore[index]
                raise KQLParseError("Missing closing ')' in KQL query")
            _consume()
            return inner
        if tok[0] == "RPAREN":
            raise KQLParseError("Unexpected ')' in KQL query")
        if tok[0] == "OP":
            raise KQLParseError(f"Unexpected operator {tok[1]!r}")
        if _is_kw(tok, "AND") or _is_kw(tok, "OR"):
            raise KQLParseError(f"Unexpected boolean operator {tok[1]!r}")

        if tok[0] == "WORD":
            nxt = _peek(1)
            if nxt is not None and nxt[0] == "OP":
                field_name = _consume()[1]
                op = _consume()[1]
                if not _SAFE_FIELD_RE.match(field_name):
                    raise KQLParseError(f"Invalid field path: {field_name!r}")
                val = _read_value_after_op()
                if op in (">=", "<=", ">", "<"):
                    if not _NUMERIC_RE.match(val):
                        raise KQLParseError(f"Numeric value required for {field_name}{op}{val}")
                return KQLNode("field", (field_name, op, val))

        # Free-text term
        _kind, val = _consume()
        return KQLNode("text", val)

    ast = _parse_or()
    if idx != n:
        raise KQLParseError(f"Unexpected trailing token {tokens[idx][1]!r}")
    return ast


def compile_kql_to_sql(query: str) -> Tuple[str, List[Any]]:
    """Compiles a KQL-lite query string into a parameterized PostgreSQL WHERE expression."""
    ast = parse_kql(query)
    params: List[Any] = []

    def _emit(node: KQLNode) -> str:
        if node.kind == "and":
            left = _emit(node.value[0])
            right = _emit(node.value[1])
            return f"({left} AND {right})"
        if node.kind == "or":
            left = _emit(node.value[0])
            right = _emit(node.value[1])
            return f"({left} OR {right})"
        if node.kind == "not":
            inner = _emit(node.value)
            return f"(NOT {inner})"
        if node.kind == "text":
            like_val = f"%{_escape_like(str(node.value))}%"
            params.extend([like_val, like_val])
            return "(COALESCE(doc->>'message', '') ILIKE %s ESCAPE '\\' OR COALESCE(doc->'event'->>'original', '') ILIKE %s ESCAPE '\\')"

        field_name, op, raw_val = node.value
        val = str(raw_val)

        if field_name in _INDEXED_COLUMNS:
            col, col_type = _INDEXED_COLUMNS[field_name]
            if col_type == "inet":
                if op not in (":", "="):
                    raise KQLParseError(f"Operator {op!r} is not supported for IP field {field_name!r}")
                if "/" in val:
                    try:
                        net = str(ipaddress.ip_network(val, strict=False))
                    except ValueError as exc:
                        raise KQLParseError(f"Invalid CIDR network {val!r}") from exc
                    params.append(net)
                    return f"({col} IS NOT NULL AND {col} <<= %s::inet)"
                if "*" in val:
                    params.append(_wildcard_to_like(val))
                    return f"({col} IS NOT NULL AND host({col}) ILIKE %s ESCAPE '\\')"
                try:
                    ip_norm = str(ipaddress.ip_address(val))
                except ValueError as exc:
                    raise KQLParseError(f"Invalid IP address {val!r}") from exc
                params.append(ip_norm)
                return f"({col} = %s::inet)"

            if op in (">=", "<=", ">", "<"):
                params.append(float(val))
                return f"({col} ~ '^-?[0-9]+(\\.[0-9]+)?$' AND ({col})::double precision {op} %s)"
            if "*" in val:
                params.append(_wildcard_to_like(val))
                return f"({col} ILIKE %s ESCAPE '\\')"
            params.append(val)
            return f"({col} = %s)"

        # Arbitrary ECS JSONB dotted path
        path_parts = field_name.split(".")
        if op in (">=", "<=", ">", "<"):
            params.extend([path_parts, path_parts, float(val)])
            return f"((doc #>> %s) ~ '^-?[0-9]+(\\.[0-9]+)?$' AND (doc #>> %s)::double precision {op} %s)"

        if field_name in ("destination.ip", "dst_ip") and "/" in val:
            try:
                net = str(ipaddress.ip_network(val, strict=False))
            except ValueError as exc:
                raise KQLParseError(f"Invalid CIDR network {val!r}") from exc
            params.extend([path_parts, path_parts, net])
            return "((doc #>> %s) ~ '^[0-9a-fA-F:.]+$' AND (doc #>> %s)::inet <<= %s::inet)"

        if "*" in val:
            params.extend([path_parts, _wildcard_to_like(val)])
            return "(doc #>> %s ILIKE %s ESCAPE '\\')"

        params.extend([path_parts, val])
        return "(doc #>> %s = %s)"

    sql_expr = _emit(ast)
    return sql_expr, params


def compile_kql_to_predicate(query: str) -> Callable[[ECSEvent], bool]:
    """Compiles a KQL-lite query string into an in-memory ECSEvent predicate."""
    ast = parse_kql(query)

    def _build(node: KQLNode) -> Callable[[ECSEvent], bool]:
        if node.kind == "and":
            left = _build(node.value[0])
            right = _build(node.value[1])
            return lambda ev: left(ev) and right(ev)
        if node.kind == "or":
            left = _build(node.value[0])
            right = _build(node.value[1])
            return lambda ev: left(ev) or right(ev)
        if node.kind == "not":
            inner = _build(node.value)
            return lambda ev: not inner(ev)
        if node.kind == "text":
            needle = str(node.value).casefold()
            return lambda ev: needle in (ev.message or "").casefold() or needle in (ev.event.original or "").casefold()

        field_name, op, raw_val = node.value
        val = str(raw_val)
        canonical_field = _FIELD_ALIAS_MAP.get(field_name, field_name)

        if canonical_field in ("source.ip", "destination.ip") and op in (":", "="):
            if "/" in val:
                try:
                    net = ipaddress.ip_network(val, strict=False)
                except ValueError as exc:
                    raise KQLParseError(f"Invalid CIDR network {val!r}") from exc

                def _cidr_pred(ev: ECSEvent) -> bool:
                    actual = extract_ecs_field(ev, canonical_field)
                    if not actual:
                        return False
                    try:
                        return ipaddress.ip_address(str(actual)) in net
                    except ValueError:
                        return False

                return _cidr_pred

            if "*" not in val:
                try:
                    target_ip = str(ipaddress.ip_address(val))
                except ValueError as exc:
                    raise KQLParseError(f"Invalid IP address {val!r}") from exc

                def _ip_eq(ev: ECSEvent) -> bool:
                    actual = extract_ecs_field(ev, canonical_field)
                    if not actual:
                        return False
                    try:
                        return str(ipaddress.ip_address(str(actual))) == target_ip
                    except ValueError:
                        return False

                return _ip_eq

        if op in (">=", "<=", ">", "<"):
            target_num = float(val)

            def _num_pred(ev: ECSEvent) -> bool:
                actual = extract_ecs_field(ev, canonical_field)
                if actual is None:
                    return False
                try:
                    num = float(actual)
                except (TypeError, ValueError):
                    return False
                if op == ">=":
                    return num >= target_num
                if op == "<=":
                    return num <= target_num
                if op == ">":
                    return num > target_num
                return num < target_num

            return _num_pred

        if "*" in val:
            pat = _wildcard_to_regex(val)

            def _wild_pred(ev: ECSEvent) -> bool:
                actual = extract_ecs_field(ev, canonical_field)
                if actual is None:
                    return False
                if isinstance(actual, list):
                    return any(pat.match(str(item)) is not None for item in actual)
                return pat.match(str(actual)) is not None

            return _wild_pred

        def _eq_pred(ev: ECSEvent) -> bool:
            actual = extract_ecs_field(ev, canonical_field)
            if actual is None:
                return False
            if isinstance(actual, list):
                return any(str(item) == val for item in actual)
            if hasattr(actual, "value"):
                return str(actual.value) == val
            return str(actual) == val

        return _eq_pred

    return _build(ast)
