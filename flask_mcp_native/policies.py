from __future__ import annotations

import copy
import re
from dataclasses import dataclass
from typing import Any, Callable, Pattern

_DATA_KEYS = {
    "redact",
    "redact_patterns",
    "allow_fields",
    "deny_fields",
    "array_limits",
    "default_array_limit",
    "marker",
}


@dataclass
class DataPolicy:
    """Declarative data-level restrictions applied to tool responses."""

    redact: dict[str, Any] | None = None
    redact_patterns: list[str | Pattern[str]] | None = None
    allow_fields: list[str] | None = None
    deny_fields: list[str] | None = None
    array_limits: dict[str, int] | None = None
    default_array_limit: int | None = None
    marker: str = "[REDACTED]"


def compile_data_policies(policies: list[Any] | None) -> list[DataPolicy]:
    """Extract data-level policies from a flat ``policies=[...]`` list."""
    compiled: list[DataPolicy] = []
    for entry in policies or []:
        if isinstance(entry, DataPolicy):
            compiled.append(entry)
            continue
        if not isinstance(entry, dict):
            continue
        source = entry.get("data_policy")
        if isinstance(source, DataPolicy):
            compiled.append(source)
            continue
        if isinstance(source, dict):
            compiled.append(DataPolicy(**{k: v for k, v in source.items() if k in _DATA_KEYS}))
            continue
        if any(k in entry for k in _DATA_KEYS):
            compiled.append(DataPolicy(**{k: v for k, v in entry.items() if k in _DATA_KEYS}))
    return compiled


def _matches(path: str, pattern: str) -> bool:
    parts = path.split(".") if path else []
    pats = pattern.split(".") if pattern else []
    if not pats:
        return False
    if len(pats) == 1:
        return any(p == pats[0] for p in parts)
    if len(parts) != len(pats):
        return False
    return all(q == "*" or p == q for p, q in zip(parts, pats))


def _is_prefix(pattern: str, path: str) -> bool:
    p = pattern.split(".")
    parts = path.split(".") if path else []
    return all(q == "*" or q == part for q, part in zip(p, parts))


def _redact_pass(node: Any, path: str, policy: DataPolicy, report: dict[str, int], patterns: list[Pattern[str]]) -> Any:
    marker = policy.marker
    redact = policy.redact or {}
    lower_redact = {k.lower(): v for k, v in redact.items() if "." not in k}
    if isinstance(node, dict):
        out: dict[str, Any] = {}
        for key, value in node.items():
            child = f"{path}.{key}" if path else str(key)
            replacement = None
            has_replacement = False
            if key.lower() in lower_redact:
                replacement = lower_redact[key.lower()]
                has_replacement = True
            elif child in redact:
                replacement = redact[child]
                has_replacement = True
            else:
                for pat, repl in redact.items():
                    if "." in pat and _matches(child, pat):
                        replacement = repl
                        has_replacement = True
                        break
            if has_replacement:
                out[key] = replacement(value) if callable(replacement) else (marker if replacement is None else replacement)
                report["redactions"] += 1
            else:
                out[key] = _redact_pass(value, child, policy, report, patterns)
        return out
    if isinstance(node, list):
        return [_redact_pass(item, f"{path}.*", policy, report, patterns) for item in node]
    if isinstance(node, tuple):
        return tuple(_redact_pass(item, f"{path}.*", policy, report, patterns) for item in node)
    if isinstance(node, str) and patterns:
        result = node
        for pattern in patterns:
            result, count = pattern.subn(marker, result)
            report["redactions"] += count
        return result
    return node


def _field_pass(node: Any, path: str, policy: DataPolicy, report: dict[str, int]) -> Any:
    if isinstance(node, dict):
        out: dict[str, Any] = {}
        for key, value in node.items():
            child = f"{path}.{key}" if path else str(key)
            if any(_matches(child, pat) for pat in (policy.deny_fields or [])):
                report["dropped_fields"] += 1
                continue
            if policy.allow_fields and not any(
                _matches(child, pat) or _is_prefix(pat, child) for pat in policy.allow_fields
            ):
                report["dropped_fields"] += 1
                continue
            out[key] = _field_pass(value, child, policy, report)
        return out
    if isinstance(node, list):
        return [_field_pass(item, f"{path}.*", policy, report) for item in node]
    if isinstance(node, tuple):
        return tuple(_field_pass(item, f"{path}.*", policy, report) for item in node)
    return node


def _array_pass(node: Any, path: str, policy: DataPolicy, report: dict[str, int]) -> Any:
    if isinstance(node, dict):
        return {key: _array_pass(value, f"{path}.{key}" if path else str(key), policy, report)
                for key, value in node.items()}
    if isinstance(node, (list, tuple)):
        limits = policy.array_limits or {}
        limit = None
        for pat, cap in limits.items():
            if pat == "*" or _matches(path, pat):
                limit = int(cap)
                break
        if limit is None and policy.default_array_limit is not None:
            limit = int(policy.default_array_limit)
        capped = node
        if limit is not None and len(node) > max(0, limit):
            capped = node[: max(0, limit)]
            report["truncated_arrays"] += 1
            report["omitted_items"] += len(node) - len(capped)
        items = [_array_pass(item, f"{path}.*", policy, report) for item in capped]
        return tuple(items) if isinstance(node, tuple) else items
    return node


def apply_data_policy(
    data: Any, policy: DataPolicy | dict[str, Any], *, marker: str = "[REDACTED]"
) -> tuple[Any, dict[str, int]]:
    """Apply redaction, field restrictions, then array limits on a deep copy."""
    if isinstance(policy, dict):
        policy = DataPolicy(**{k: v for k, v in policy.items() if k in _DATA_KEYS})
    if policy.marker == "[REDACTED]" and marker != "[REDACTED]":
        policy = DataPolicy(**{**vars(policy), "marker": marker})
    report = {
        "redactions": 0,
        "dropped_fields": 0,
        "truncated_arrays": 0,
        "omitted_items": 0,
    }
    patterns = [re.compile(p) if isinstance(p, str) else p for p in (policy.redact_patterns or [])]
    current = copy.deepcopy(data)
    current = _redact_pass(current, "", policy, report, patterns)
    current = _field_pass(current, "", policy, report)
    current = _array_pass(current, "", policy, report)
    return current, report
