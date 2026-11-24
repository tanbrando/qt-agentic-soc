"""
YAML Rule Schema Validator, Sigma-lite Boolean Condition Parser, & Loader (Sections 9.0-9.3).
Validates rule YAML files with Pydantic v2; invalid rules are logged and skipped
without crashing the engine or blocking valid rules.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Sequence, Set, Tuple, Union

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from server.src.common.config import parse_duration_seconds
from server.src.common.schemas import AlertLevel

logger = logging.getLogger(__name__)

_SUPPORTED_SELECTION_OPS = frozenset(
    {
        "eq",
        "in",
        "iin",
        "contains",
        "icontains",
        "startswith",
        "istartswith",
        "endswith",
        "iendswith",
        "re",
        "ire",
        "cidr",
        "exists",
        "gte",
        "gt",
        "lte",
        "lt",
    }
)

_COND_TOKEN_RE = re.compile(r"\s*(?:(\()|(\))|([A-Za-z_][A-Za-z0-9_-]*))")


@dataclass(frozen=True)
class BoolNode:
    """AST node for safe Sigma-lite boolean condition expressions."""
    kind: Literal["ref", "not", "and", "or"]
    value: Any


def parse_condition_expr(expr: str, valid_refs: Set[str]) -> BoolNode:
    """
    Safe recursive-descent parser for boolean expressions over named selections.
    Grammar:
      or_expr  := and_expr ( 'or' and_expr )*
      and_expr := not_expr ( 'and' not_expr )*
      not_expr := 'not' not_expr | primary
      primary  := '(' or_expr ')' | IDENT
    """
    tokens: List[str] = []
    pos = 0
    n = len(expr)
    while pos < n:
        if expr[pos].isspace():
            pos += 1
            continue
        m = _COND_TOKEN_RE.match(expr, pos)
        if not m:
            raise ValueError(f"Unexpected character in condition_expr at position {pos}: {expr[pos:]!r}")
        tok = m.group(1) or m.group(2) or m.group(3)
        assert tok is not None
        tokens.append(tok)
        pos = m.end()

    if not tokens:
        raise ValueError("condition_expr cannot be empty")

    idx = 0

    def _peek() -> Optional[str]:
        return tokens[idx] if idx < len(tokens) else None

    def _consume() -> str:
        nonlocal idx
        tok = tokens[idx]
        idx += 1
        return tok

    def _parse_or() -> BoolNode:
        node = _parse_and()
        while (_peek() or "").lower() == "or":
            _consume()
            rhs = _parse_and()
            node = BoolNode("or", (node, rhs))
        return node

    def _parse_and() -> BoolNode:
        node = _parse_not()
        while (_peek() or "").lower() == "and":
            _consume()
            rhs = _parse_not()
            node = BoolNode("and", (node, rhs))
        return node

    def _parse_not() -> BoolNode:
        if (_peek() or "").lower() == "not":
            _consume()
            return BoolNode("not", _parse_not())
        return _parse_primary()

    def _parse_primary() -> BoolNode:
        tok = _peek()
        if tok is None:
            raise ValueError("Unexpected end of condition_expr")
        if tok == "(":
            _consume()
            inner = _parse_or()
            if _peek() != ")":
                raise ValueError("Missing closing ')' in condition_expr")
            _consume()
            return inner
        if tok == ")":
            raise ValueError("Unexpected ')' in condition_expr")
        low = tok.lower()
        if low in ("and", "or", "not"):
            raise ValueError(f"Unexpected operator {tok!r} in condition_expr")
        _consume()
        if tok not in valid_refs:
            raise ValueError(
                f"Unknown selection reference {tok!r} in condition_expr "
                f"(available: {sorted(valid_refs)})"
            )
        return BoolNode("ref", tok)

    ast = _parse_or()
    if idx != len(tokens):
        raise ValueError(f"Unexpected trailing token {tokens[idx]!r} in condition_expr")
    return ast


def _validate_selection_mapping(selection: Dict[str, Any]) -> None:
    """Validates selection operators, regex patterns, and CIDR blocks."""
    for raw_key, expected in selection.items():
        if "|" in raw_key:
            _field, op = raw_key.split("|", 1)
        else:
            op = "eq"
        if op not in _SUPPORTED_SELECTION_OPS:
            raise ValueError(f"Unsupported selection operator {op!r} in key {raw_key!r}")
        if op in ("re", "ire"):
            try:
                flags = re.IGNORECASE if op == "ire" else 0
                re.compile(str(expected), flags)
            except re.error as exc:
                raise ValueError(f"Invalid regex in selection {raw_key!r}: {exc}") from exc
        elif op == "cidr":
            targets = expected if isinstance(expected, list) else [expected]
            if not targets:
                raise ValueError(f"CIDR selection {raw_key!r} must not be empty")
            for cidr_str in targets:
                try:
                    ipaddress.ip_network(str(cidr_str).strip(), strict=False)
                except ValueError as exc:
                    raise ValueError(f"Invalid CIDR {cidr_str!r} in selection {raw_key!r}: {exc}") from exc


def _validate_filter_blocks(filter_spec: Optional[Union[Dict[str, Any], List[Dict[str, Any]]]]) -> None:
    if filter_spec is None:
        return
    if isinstance(filter_spec, dict):
        if filter_spec:
            _validate_selection_mapping(filter_spec)
    elif isinstance(filter_spec, list):
        for item in filter_spec:
            if not isinstance(item, dict) or not item:
                raise ValueError("Each item in filter list must be a non-empty mapping")
            _validate_selection_mapping(item)


class SequenceStepSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    selection: Dict[str, Any] = Field(default_factory=dict)
    any_of: List[Dict[str, Any]] = Field(default_factory=list)
    filter: Optional[Union[Dict[str, Any], List[Dict[str, Any]]]] = None
    min_count: int = Field(default=1, ge=1)

    @model_validator(mode="after")
    def _validate_step(self) -> SequenceStepSpec:
        if not self.selection and not self.any_of:
            raise ValueError("Sequence step requires non-empty selection or any_of")
        if self.selection:
            _validate_selection_mapping(self.selection)
        for branch in self.any_of:
            if not branch:
                raise ValueError("Sequence step any_of branch cannot be empty")
            _validate_selection_mapping(branch)
        _validate_filter_blocks(self.filter)
        return self


class RuleDetectionSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["match", "event_count", "value_count", "sequence"]
    group_by: List[str] = Field(default_factory=list)
    timespan: Optional[str] = None
    condition: Optional[Dict[str, Any]] = None
    steps: Optional[List[SequenceStepSpec]] = None

    @model_validator(mode="after")
    def _validate_by_type(self) -> RuleDetectionSpec:
        if self.type == "match":
            return self

        if not self.group_by:
            raise ValueError(f"detection.group_by is required for rule type {self.type!r}")
        if not self.timespan:
            raise ValueError(f"detection.timespan is required for rule type {self.type!r}")
        parse_duration_seconds(self.timespan)

        if self.type == "event_count":
            if not self.condition or "gte" not in self.condition or int(self.condition["gte"]) < 1:
                raise ValueError("event_count requires condition.gte >= 1")
        elif self.type == "value_count":
            if (
                not self.condition
                or not self.condition.get("field")
                or "gte" not in self.condition
                or int(self.condition["gte"]) < 1
            ):
                raise ValueError("value_count requires condition.field and condition.gte >= 1")
        elif self.type == "sequence":
            if not self.steps or len(self.steps) < 2:
                raise ValueError("sequence requires at least 2 steps")
        return self


class RuleYamlSpec(BaseModel):
    """Pydantic v2 contract for YAML detection rules (Sigma-lite v1.2)."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    level: AlertLevel
    enabled: bool = True
    description: Optional[str] = None
    author: Optional[str] = None
    tags: List[str] = Field(default_factory=list)
    cooldown: Optional[str] = None
    selection: Dict[str, Any] = Field(default_factory=dict)
    any_of: List[Dict[str, Any]] = Field(default_factory=list)
    filter: Optional[Union[Dict[str, Any], List[Dict[str, Any]]]] = None
    selections: Dict[str, Dict[str, Any]] = Field(default_factory=dict)
    condition_expr: Optional[str] = None
    detection: RuleDetectionSpec

    @model_validator(mode="after")
    def _validate_rule_semantics(self) -> RuleYamlSpec:
        if self.cooldown is not None:
            parse_duration_seconds(self.cooldown)

        has_matcher = bool(self.selection or self.any_of or (self.selections and self.condition_expr))
        if self.detection.type in ("match", "event_count", "value_count") and not has_matcher:
            raise ValueError(
                f"selection, any_of, or selections+condition_expr is required for rule type {self.detection.type!r}"
            )

        if self.selection:
            _validate_selection_mapping(self.selection)
        for branch in self.any_of:
            if not branch:
                raise ValueError("any_of branch must be a non-empty mapping")
            _validate_selection_mapping(branch)
        _validate_filter_blocks(self.filter)

        if self.selections:
            for name, mapping in self.selections.items():
                if not mapping:
                    raise ValueError(f"selections.{name} must be a non-empty mapping")
                _validate_selection_mapping(mapping)
            if not self.condition_expr:
                raise ValueError("condition_expr is required when selections is defined")
            parse_condition_expr(self.condition_expr, set(self.selections.keys()))
        elif self.condition_expr:
            raise ValueError("selections mapping is required when condition_expr is defined")

        return self

    @property
    def cooldown_seconds(self) -> int:
        if not self.cooldown or self.detection.type == "match":
            return 0
        return parse_duration_seconds(self.cooldown)

    @property
    def timespan_seconds(self) -> int:
        if not self.detection.timespan:
            return 0
        return parse_duration_seconds(self.detection.timespan)


def load_rule_spec_from_yaml_str(raw_yaml: str, source_name: str = "<inline>") -> RuleYamlSpec:
    """Parses and validates a YAML string into a RuleYamlSpec."""
    data = yaml.safe_load(raw_yaml)
    if not isinstance(data, dict):
        raise ValueError(f"Rule {source_name} must contain a YAML mapping")
    return RuleYamlSpec.model_validate(data)


def load_rule_spec_from_file(yaml_path: Path) -> RuleYamlSpec:
    """Loads and validates a single YAML rule file."""
    return load_rule_spec_from_yaml_str(yaml_path.read_text(encoding="utf-8"), source_name=yaml_path.name)


def load_rule_entries_from_dir(rules_dir: Path) -> List[Tuple[Path, str, RuleYamlSpec]]:
    """Loads valid (path, raw_yaml, RuleYamlSpec) tuples from rules_dir."""
    if not rules_dir.exists():
        logger.warning("Rules directory does not exist: %s", rules_dir)
        return []

    entries: List[Tuple[Path, str, RuleYamlSpec]] = []
    files = sorted(
        p for p in rules_dir.iterdir() if p.is_file() and p.suffix in (".yaml", ".yml")
    )
    for path in files:
        try:
            raw_yaml = path.read_text(encoding="utf-8")
            spec = load_rule_spec_from_yaml_str(raw_yaml, source_name=path.name)
            entries.append((path, raw_yaml, spec))
        except (yaml.YAMLError, ValidationError, ValueError, OSError) as exc:
            logger.error("Skipping invalid rule file %s: %s", path.name, exc)
    return entries


def load_rule_specs_from_dir(rules_dir: Path) -> List[RuleYamlSpec]:
    """
    Loads all *.yaml / *.yml rule files from `rules_dir`.
    Invalid files are logged clearly and skipped without crashing the engine.
    """
    return [spec for _path, _raw, spec in load_rule_entries_from_dir(rules_dir)]
