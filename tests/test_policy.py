import asyncio
import json

import pytest
from flask import Flask

from flask_mcp_native import (
    DataPolicy,
    FlaskMCP,
    apply_data_policy,
    get_token_counter,
    truncate_to_token_budget,
)


def _fn(tool):
    return getattr(tool, "fn", getattr(tool, "func", None))


def _tools(mcp):
    mgr = mcp._tool_manager
    if hasattr(mgr, "_tools"):
        return mgr._tools
    return {t.name: t for t in mgr.list_tools()}


def _call(tool, **kwargs):
    return asyncio.run(_fn(tool)(**kwargs))


def _app_and_mcp(**kwargs):
    app = Flask(__name__)
    options = {"include": ["*"], "read_only": False, "expose_all": True}
    options.update(kwargs)
    mcp = FlaskMCP(app, **options)
    return app, mcp


def _json_route(app, payload):
    @app.route("/data", methods=["GET"])
    def data():
        return payload


def test_apply_data_policy_redacts_keys_paths_and_patterns():
    source = {
        "user": {"name": "Ada", "password": "hunter2", "api_key": "sk-secret"},
        "notes": "call 555-1234 before 2026-01-01",
        "items": [{"token": "abc"}],
    }
    policy = DataPolicy(
        redact={"password": "[REDACTED]", "api_key": "[REDACTED]", "items.*.token": "***"},
        redact_patterns=[r"\d{3}-\d{4}"],
    )
    out, report = apply_data_policy(source, policy)
    assert out["user"]["password"] == "[REDACTED]"
    assert out["user"]["api_key"] == "[REDACTED]"
    assert out["items"][0]["token"] == "***"
    assert "555-1234" not in out["notes"]
    assert report["redactions"] >= 3
    assert source["user"]["password"] == "hunter2"
    assert json.loads(json.dumps(out)) == out


def test_apply_data_policy_field_restrictions_and_array_limits():
    source = {
        "public": {"id": 1, "secret_note": "private"},
        "items": [{"id": i, "noise": "x"} for i in range(10)],
        "metrics": list(range(20)),
    }
    policy = DataPolicy(
        deny_fields=["public.secret_note"],
        array_limits={"items": 3, "*": 5},
    )
    out, report = apply_data_policy(source, policy)
    assert "secret_note" not in out["public"]
    assert len(out["items"]) == 3
    assert len(out["metrics"]) == 5
    assert report["dropped_fields"] == 1
    assert report["truncated_arrays"] == 2
    assert report["omitted_items"] == 22


def test_allow_fields_keeps_wildcard_ancestors():
    source = {"users": [{"id": 1, "name": "Ada", "secret": "x"}], "meta": "drop"}
    out, report = apply_data_policy(source, DataPolicy(allow_fields=["users.*.id", "users.*.name"]))
    assert out == {"users": [{"id": 1, "name": "Ada"}]}
    assert report["dropped_fields"] == 2


def test_data_policy_on_route_response():
    app, mcp = _app_and_mcp(
        data_policy=DataPolicy(
            redact={"password": "[REDACTED]"},
            array_limits={"items": 2},
        )
    )
    _json_route(app, {"password": "topsecret", "items": [1, 2, 3, 4]})
    mcp.discover()
    res = _call(_tools(mcp)["data"])
    assert res["password"] == "[REDACTED]"
    assert res["items"] == [1, 2]
    assert res["policy"]["redactions"] == 1
    assert res["policy"]["omitted_items"] == 2


def test_inline_data_policy_and_call_deny_coexist():
    app, mcp = _app_and_mcp(
        policies=[
            {"tool": "secret*", "deny": True, "message": "blocked"},
            {"redact": {"token": "***"}},
        ]
    )
    _json_route(app, {"token": "s3cr3t"})
    mcp.discover()
    res = _call(_tools(mcp)["data"])
    assert res["token"] == "***"


def test_real_tiktoken_counter_and_heuristic_difference():
    counter = get_token_counter("cl100k_base")
    text = "The quick brown fox jumps over the lazy dog. " * 20
    assert counter(text) > 20
    assert counter(text) != max(1, len(text) // 4)
    assert get_token_counter(model="gpt-4o") is not None


def test_token_budget_reject_by_default():
    app, mcp = _app_and_mcp(max_response_tokens=10)
    _json_route(app, {"payload": "x" * 500})
    mcp.discover()
    res = _call(_tools(mcp)["data"])
    assert res["error"] is True
    assert res["status_code"] == 413
    assert res["budget"] == 10
    assert res["tokens"] > 10


def test_token_truncation_keeps_valid_json_and_under_budget():
    app, mcp = _app_and_mcp(
        max_response_tokens=40,
        token_truncation=True,
        data_policy=DataPolicy(redact={"password": "[REDACTED]"}),
    )
    _json_route(app, {"password": "hunter2", "items": [{"id": i, "blob": "z" * 60} for i in range(20)]})
    mcp.discover()
    res = _call(_tools(mcp)["data"])
    assert res.get("truncated") is True
    assert res.get("budget") == 40
    assert res.get("tokens", 10**9) <= 40
    assert "hunter2" not in json.dumps(res)


def test_truncate_to_token_budget_never_emits_invalid_json():
    counter = get_token_counter("cl100k_base")
    data = {"items": [{"i": i, "text": "alpha bravo charlie " * 10} for i in range(30)], "secret": "s3cr3t"}
    for budget in (1, 5, 20, 80):
        safe, report = truncate_to_token_budget(data, budget, counter)
        serialized = json.dumps(safe, ensure_ascii=False, default=str)
        assert json.loads(serialized) == safe
        assert counter(serialized) <= budget
        assert report["budget"] == budget
        assert isinstance(report["truncated"], bool)


def test_manual_tool_call_path_enforces_policy_and_budget():
    app, mcp = _app_and_mcp(
        max_response_tokens=30,
        token_truncation=True,
        data_policy=DataPolicy(redact={"password": "[REDACTED]"}),
    )

    @mcp.tool(name="manual_secret")
    def manual_secret():
        return {"password": "hunter2", "items": list(range(50))}

    mcp.discover()
    res = mcp.call("manual_secret")
    assert "hunter2" not in json.dumps(res)
    assert res.get("truncated") is True
    assert res.get("tokens", 10**9) <= 30
