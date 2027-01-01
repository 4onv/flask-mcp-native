import asyncio
import json

import pytest
from flask import Blueprint, Flask

from flask_mcp_native import FlaskMCP
from flask_mcp_native.audit import audit_app, generate_authorize, render_audit


@pytest.fixture
def app():
    app = Flask(__name__)
    api = Blueprint("api", __name__)

    @api.route("/items/<int:item_id>", methods=["GET", "PATCH"])
    def item(item_id):
        return {"item_id": item_id}

    app.register_blueprint(api)

    @app.get("/health")
    def health():
        return {"ok": True}

    return app


def test_inventory_is_stable_before_binding(app):
    report = audit_app(app)
    assert json.loads(json.dumps(report)) == report
    assert render_audit(report).splitlines() == [
        "FlaskMCP pre-flight: 0 of 3 route methods selected",
        "FlaskMCP is not bound to this app.",
        "[skipped] GET /health (health)",
        "[skipped] GET /items/<int:item_id> (api.item)",
        "[skipped] PATCH /items/<int:item_id> (api.item)",
    ]
    assert "flask_mcp_native" not in app.extensions


def test_empty_app():
    report = audit_app(Flask(__name__))
    assert report["routes"] == []
    assert "0 of 0" in render_audit(report)
    assert not generate_authorize(report)({})


@pytest.mark.parametrize(
    "options, expected",
    [
        ({"include": []}, set()),
        ({"include": ["api.*"]}, {("api.item", "GET")}),
        ({"expose_all": True, "exclude": ["api.*"]}, {("health", "GET")}),
        (
            {"include": ["api.*"], "read_only": False},
            {("api.item", "GET"), ("api.item", "PATCH")},
        ),
    ],
)
def test_selection_matches_discovery(app, options, expected):
    mcp = FlaskMCP(app, auto_discover=False, **options)
    report = audit_app(app)
    assert mcp.list_tools() == []
    selected = {(r["endpoint"], r["method"]) for r in report["routes"] if r["selected"]}
    assert selected == expected
    mcp.discover()
    assert {(t["endpoint"], t["method"]) for t in mcp.list_tools()} == selected
    assert audit_app(app) == report


def test_missing_allowlist_and_rebound_app(app):
    mcp = FlaskMCP(app)
    report = audit_app(app)
    assert "explicit include" in render_audit(report)
    assert not any(r["selected"] for r in report["routes"])
    mcp.init_app(Flask("other"))
    assert "not bound" in render_audit(audit_app(app))


def test_findings_are_scoped_to_selected_methods(app):
    FlaskMCP(app, include=["api.*"], read_only=False)
    health, get, patch = audit_app(app)["routes"]
    assert health["findings"] == []
    assert get["findings"] == ["No MCP authorize hook configured."]
    assert patch["findings"] == get["findings"] + ["Mutation has no confirmation hook."]


def test_required_confirmation_without_hook_is_reported_as_blocked(app):
    FlaskMCP(app, expose_all=True, read_only=False, require_mutation_confirmation=True)
    text = render_audit(audit_app(app))
    assert "expose_all=True" in text
    assert "Mutation blocked" in text
    assert "Mutation has no confirmation hook" not in text


def test_custom_method_is_outside_confirmation_gate(app):
    @app.route("/collection", methods=["PROPFIND"])
    def collection():
        return {}

    FlaskMCP(
        app, include=["collection"], read_only=False, require_mutation_confirmation=True
    )
    assert "outside the mutation confirmation gate" in render_audit(audit_app(app))


def test_audit_does_not_invoke_callbacks_or_views(app):
    def unexpected(*args):
        pytest.fail("Audit must not execute application code")

    app.view_functions["api.item"] = unexpected
    FlaskMCP(
        app,
        include=["api.*"],
        read_only=False,
        authorize=unexpected,
        confirm_mutations=unexpected,
    )
    report = audit_app(app)
    assert all(not r["findings"] for r in report["routes"])


def test_approvals_are_exact_and_frozen(app):
    report = audit_app(app)
    ctx = {"endpoint": "api.item", "method": "GET", "rule": "/items/<int:item_id>"}
    assert not generate_authorize(report)(ctx)
    approvals = [("api.item", "GET", "/items/<int:item_id>")]
    authorize = generate_authorize(report, allow=approvals)
    approvals.clear()
    assert authorize(ctx)
    assert not authorize({})
    assert not authorize(dict(ctx, method="PATCH"))
    assert not authorize(dict(ctx, rule="/other"))
    assert not authorize(dict(ctx, endpoint="other"))
    assert not authorize(dict(ctx, method=[]))
    with pytest.raises(ValueError, match="audited"):
        generate_authorize(report, allow=[("api.item", "GET", "*")])


def test_generated_hook_filters_real_tool_calls(app):
    authorize = generate_authorize(
        audit_app(app), allow=[("api.item", "GET", "/items/<int:item_id>")]
    )
    mcp = FlaskMCP(app, include=["api.*"], read_only=False, authorize=authorize)
    mcp.discover()
    tools = mcp._tool_manager._tools
    calls = {}
    for meta in mcp.list_tools():
        tool = tools[meta["name"]]
        fn = getattr(tool, "fn", getattr(tool, "func", None))
        calls[meta["method"]] = asyncio.run(fn(item_id=42))
    assert calls["GET"] == {"item_id": 42}
    assert calls["PATCH"]["status_code"] == 403
