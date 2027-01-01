"""Flask CLI integration for the pre-flight audit."""

import json

import click
from flask import current_app
from flask.cli import with_appcontext

from .audit import audit_app, render_audit


@click.command("mcp-audit")
@click.option("--json", "as_json", is_flag=True, help="Print the report as JSON.")
@click.option(
    "--fail-on-findings",
    is_flag=True,
    help="Exit with status 1 if the report contains any findings.",
)
@with_appcontext
def mcp_audit(as_json: bool, fail_on_findings: bool) -> None:
    """Review FlaskMCP route selection and hooks without invoking any tools."""
    report = audit_app(current_app._get_current_object())
    click.echo(json.dumps(report, indent=2) if as_json else render_audit(report))
    if fail_on_findings and (
        report["findings"] or any(route["findings"] for route in report["routes"])
    ):
        raise click.exceptions.Exit(1)
