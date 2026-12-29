from __future__ import annotations

import copy
import json
from typing import Any, Callable

_ENCODINGS: dict[str, Any] = {}
_ESSENTIAL_KEYS = frozenset({"status_code", "error", "body", "truncated", "budget", "tokens", "policy"})


def get_token_counter(encoding: str = "cl100k_base", model: str | None = None) -> Callable[[str], int]:
    """Return a real tiktoken-based counter for strings."""
    try:
        import tiktoken
    except ImportError as e:
        raise RuntimeError(
            "tiktoken is required for token budgeting; install flask-mcp-native[tokens]"
        ) from e
    key = model or encoding
    if key not in _ENCODINGS:
        _ENCODINGS[key] = (
            tiktoken.encoding_for_model(model) if model else tiktoken.get_encoding(encoding)
        )
    enc = _ENCODINGS[key]
    return lambda text: len(enc.encode(text, disallowed_special=()))


def _get_encoding(encoding: str) -> Any:
    if encoding not in _ENCODINGS:
        import tiktoken

        _ENCODINGS[encoding] = tiktoken.get_encoding(encoding)
    return _ENCODINGS[encoding]


def _tokens(value: Any, counter: Callable[[str], int]) -> int:
    serialized = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
    return int(counter(serialized))


def _find_arrays(node: Any, path: str = "") -> list[tuple[str, list[Any]]]:
    found: list[tuple[str, list[Any]]] = []
    if isinstance(node, list):
        found.append((path, node))
        for idx, item in enumerate(node):
            found.extend(_find_arrays(item, f"{path}.{idx}" if path else str(idx)))
    elif isinstance(node, dict):
        for key, value in node.items():
            found.extend(_find_arrays(value, f"{path}.{key}" if path else str(key)))
    return found


def _set_array(root: Any, path: str, items: list[Any]) -> None:
    parts = path.split(".") if path else []
    node = root
    for part in parts[:-1]:
        node = node[int(part)] if isinstance(node, list) else node[part]
    if parts:
        last = parts[-1]
        if isinstance(node, list):
            node[int(last)] = items
        else:
            node[last] = items


def _find_strings(node: Any) -> list[str]:
    if isinstance(node, str):
        return [node]
    if isinstance(node, list):
        return [s for item in node for s in _find_strings(item)]
    if isinstance(node, dict):
        return [s for value in node.values() for s in _find_strings(value)]
    return []


def _truncate_string_value(value: str, max_tokens: int, encoding: str) -> str:
    try:
        enc = _get_encoding(encoding)
        return enc.decode(enc.encode(value, disallowed_special=())[: max(0, max_tokens)], errors="ignore")
    except Exception:
        ratio = max(0, max_tokens) / max(1, len(value) * 0.25)
        return value[: max(0, int(len(value) * min(1.0, ratio)))]


def truncate_to_token_budget(
    data: Any, budget: int, token_counter: Callable[[str], int], *, encoding: str = "cl100k_base"
) -> tuple[Any, dict[str, Any]]:
    """Reduce data structurally until it fits ``budget`` tokens."""
    budget = max(0, int(budget))
    original = _tokens(data, token_counter)
    report: dict[str, Any] = {
        "original_tokens": original,
        "final_tokens": original,
        "budget": budget,
        "truncated": False,
        "strategy": "none",
        "omitted": 0,
    }
    if original <= budget:
        return copy.deepcopy(data), report
    current = copy.deepcopy(data)
    omitted = 0

    arrays = _find_arrays(current)
    while _tokens(current, token_counter) > budget and arrays:
        best_path, best_arr = max(arrays, key=lambda pair: len(pair[1]))
        if not best_arr:
            arrays.remove((best_path, best_arr))
            continue
        lo, hi, best = 0, len(best_arr), 0
        trial = copy.deepcopy(current)
        while lo <= hi:
            mid = (lo + hi) // 2
            _set_array(trial, best_path, best_arr[:mid])
            if _tokens(trial, token_counter) <= budget:
                best = mid
                lo = mid + 1
            else:
                hi = mid - 1
        if best <= 0:
            arrays.remove((best_path, best_arr))
            continue
        omitted += len(best_arr) - best
        _set_array(current, best_path, best_arr[:best])
        report["strategy"] = "arrays"
        arrays = _find_arrays(current)

    if _tokens(current, token_counter) > budget and isinstance(current, dict):
        keys = sorted(
            (k for k in current if k not in _ESSENTIAL_KEYS),
            key=lambda k: _tokens(current[k], token_counter),
            reverse=True,
        )
        for key in keys:
            if _tokens(current, token_counter) <= budget:
                break
            omitted += 1
            del current[key]
            report["strategy"] = "fields"

    while _tokens(current, token_counter) > budget:
        strings = _find_strings(current)
        if not strings:
            break
        longest = max(strings, key=len)
        if not longest:
            break
        target = _truncate_string_value(longest, max(1, budget), encoding)
        if target == longest:
            shortened = _truncate_string_value(longest, max(0, len(longest) // 2), encoding)
            target = shortened if shortened != longest else longest[: max(0, len(longest) // 2)]
        replaced = False
        for container in _containers(current):
            for key, value in list(container.items()) if isinstance(container, dict) else []:
                if value == longest:
                    container[key] = target
                    replaced = True
                    break
            if replaced:
                break
        if not replaced:
            break
        report["strategy"] = "strings"

    if _tokens(current, token_counter) > budget:
        preview_budget = max(0, budget - 16)
        preview = _truncate_string_value(json.dumps(current, ensure_ascii=False, default=str), preview_budget, encoding)
        current = {
            "truncated": True,
            "preview": preview,
            "original_tokens": original,
            "budget": budget,
        }
        report["strategy"] = "envelope"
        if _tokens(current, token_counter) > budget:
            current = {"truncated": True}
        if _tokens(current, token_counter) > budget:
            current = {}

    report["truncated"] = True
    report["omitted"] = omitted
    report["final_tokens"] = _tokens(current, token_counter)
    return current, report


def _containers(node: Any) -> list[Any]:
    out: list[Any] = []
    if isinstance(node, (dict, list)):
        out.append(node)
        children = node.values() if isinstance(node, dict) else node
        for child in children:
            out.extend(_containers(child))
    return out
