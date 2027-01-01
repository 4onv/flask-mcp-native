import asyncio
from unittest.mock import Mock

import pytest
from flask import Flask

from flask_mcp_native import FlaskMCP, extension


def _submit(**options):
    app = Flask(__name__)
    calls = []

    @app.post("/submit")
    def submit():
        calls.append("view")
        return {"ok": True}

    mcp = FlaskMCP(app, include=["submit"], read_only=False, **options)
    mcp.discover()
    tool = mcp._tool_manager._tools["submit"]
    fn = getattr(tool, "fn", getattr(tool, "func", None))
    return asyncio.run(fn()), calls


@pytest.fixture(
    params=[("authorize", 403), ("rate_limiter", 429), ("confirm_mutations", 400)]
)
def gate(request):
    return request.param


@pytest.mark.parametrize("decision", [False, None, 1, "yes", {"ok": True}])
def test_only_true_grants_access(gate, decision):
    name, status = gate
    result, calls = _submit(**{name: lambda ctx: decision})
    assert result["status_code"] == status
    assert not calls


def test_unexpected_async_result_denied_and_closed(gate):
    name, status = gate

    async def approve(ctx):
        return True

    result, calls = _submit(**{name: approve})
    assert result["status_code"] == status
    assert not calls


def test_hook_errors_are_private(gate, monkeypatch):
    name, status = gate
    span = Mock()
    monkeypatch.setattr(extension, "_start_otel_span", lambda *args, **kwargs: span)

    def broken(ctx):
        raise RuntimeError("internal detail")

    events = []
    result, calls = _submit(**{name: broken}, audit_log=events.append)
    assert not calls
    assert result["status_code"] == status
    assert events[0]["status_code"] == status
    assert events[0]["error"] is True
    span.set_attribute.assert_any_call(f"flask-mcp.{name}.error", True)
    assert "internal detail" not in repr((result, events, span.mock_calls))


def test_explicit_approval_preserves_hook_order_and_context():
    seen = []

    def approve(name):
        def hook(ctx):
            seen.append((name, ctx["method"], ctx["endpoint"]))
            return True

        return hook

    names = ["rate_limiter", "authorize", "confirm_mutations"]
    result, calls = _submit(**{name: approve(name) for name in names})
    assert seen == [(name, "POST", "submit") for name in names]
    assert result == {"ok": True}
    assert calls == ["view"]
