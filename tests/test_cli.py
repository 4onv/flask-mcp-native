import json

import pytest
from flask import Flask

from flask_mcp_native import FlaskMCP
from flask_mcp_native.audit import audit_app, render_audit
from flask_mcp_native.cli import mcp_audit


@pytest.fixture
def app():
    app = Flask(__name__)

    @app.get("/ping")
    def ping():
        pytest.fail("The audit must not execute the view")

    return app


def test_default_audit_is_informational(app):
    mcp = FlaskMCP(app, auto_discover=False, include=["ping"])
    result = app.test_cli_runner().invoke(mcp_audit)
    assert result.exit_code == 0
    assert result.output.rstrip() == render_audit(audit_app(app))
    assert mcp.list_tools() == []


@pytest.mark.parametrize("bound", [False, True])
def test_strict_json_preserves_global_and_route_findings(app, bound):
    if bound:
        FlaskMCP(app, include=["ping"])
    result = app.test_cli_runner().invoke(mcp_audit, ["--fail-on-findings", "--json"])
    assert result.exit_code == 1
    assert json.loads(result.output) == audit_app(app)


def test_audit_flags_async_hook_without_invoking_it(app):
    async def authorize(ctx):
        pytest.fail("The audit must not execute hooks")

    FlaskMCP(app, include=["ping"], authorize=authorize)
    result = app.test_cli_runner().invoke(mcp_audit, ["--fail-on-findings"])
    assert result.exit_code == 1
    assert "authorize must be a synchronous callable" in result.output


def test_strict_clean_report_succeeds(app):
    def authorize(ctx):
        pytest.fail("The audit must not execute hooks")

    FlaskMCP(app, include=["ping"], authorize=authorize)
    result = app.test_cli_runner().invoke(mcp_audit, ["--fail-on-findings"])
    assert result.exit_code == 0
    assert "[selected] GET /ping (ping)" in result.output
